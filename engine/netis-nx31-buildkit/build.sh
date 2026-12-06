#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
if [ "$#" -eq 0 ]; then
    exec bash "$(dirname "${BASH_SOURCE[0]}")/run-cli-build.sh" imagebuilder
fi

# WSL may append Windows PATH entries. Some contain spaces and are split into
# relative entries (for example "Files/NVIDIA"), which GNU find rejects when
# ImageBuilder uses -execdir. Keep the build environment Linux-only.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
printf 'Sanitized Linux PATH for ImageBuilder: %s\\n' "$PATH"

# OpenWrt 25.12.x ImageBuilder build for Netis NX31.
# Resolve selected packages from fresh signed feeds and verified release APKs.

source "$(dirname "${BASH_SOURCE[0]}")/versions.conf"
source "$(dirname "${BASH_SOURCE[0]}")/awg-feed.conf"
VERSION="$OPENWRT_VERSION"
[[ "$VERSION" =~ ^25\.12\.[0-9]+$ ]] || { echo "ERROR: supported builder family is OpenWrt 25.12.x; got $VERSION" >&2; exit 1; }
TARGET='mediatek'
SUBTARGET='filogic'
PROFILE='netis_nx31'
PKGARCH='aarch64_cortex-a53'
IB_NAME="openwrt-imagebuilder-${VERSION}-${TARGET}-${SUBTARGET}.Linux-x86_64"
IB_ARCHIVE="${IB_NAME}.tar.zst"
IB_URL="https://downloads.openwrt.org/releases/${VERSION}/targets/${TARGET}/${SUBTARGET}/${IB_ARCHIVE}"
AWG_FEED_URL="${AWG_FEED_ROOT}/${VERSION}/${TARGET}/${SUBTARGET}/packages.adb"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$ROOT/work"
OUTPUT_ROOT="${OPENWRT_BUILDER_CLI_OUTPUT_ROOT:-$ROOT/output}"
BACKUP_ARCHIVE="$ROOT/backup/backup-OpenWrt.tar.gz"
BUILD_FLAVOR=""
if [ -s "$BACKUP_ARCHIVE" ]; then
    BUILD_FLAVOR="-with-backup"
fi
RUN_PREFIX="openwrt-${VERSION}${BUILD_FLAVOR}_"
[[ "$1" == "$RUN_PREFIX"* && "${1#"$RUN_PREFIX"}" =~ ^[0-9a-f]{32}$ ]] ||
    { echo "ERROR: invalid ImageBuilder run name." >&2; exit 1; }
OUT="$OUTPUT_ROOT/$1"
[ ! -e "$OUT" ] || { echo "ERROR: output folder already exists: $OUT" >&2; exit 1; }
PACKAGE_FILE="$ROOT/packages.txt"
OVERLAY_UCI="$ROOT/overlay/etc/uci-defaults/99-netis-nx31-firstboot"
CHECK_CONFIG="$ROOT/check-config.sh"
source "$ROOT/stage-overlay.sh"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

mkdir -p "$WORK" "$OUT"
printf 'Build output directory: %s\\n' "$OUT"
[ -x "$CHECK_CONFIG" ] || fail "missing executable validator: $CHECK_CONFIG"
printf '\nRunning local package/UCI validation before downloading ImageBuilder...\n'
"$CHECK_CONFIG" imagebuilder
SELECTION="$(python3 "$ROOT/check-package-list.py" --selectors "$PACKAGE_FILE")"
PACKAGES="${SELECTION//$'\n'/ }"

has_package() {
    [[ " $PACKAGES " == *" $1 "* ]]
}

release_values="$(python3 "$ROOT/resolve-build-releases.py" --mode imagebuilder \
    --version "$VERSION" --packages "$PACKAGE_FILE")" || fail 'Could not resolve current compatible add-on releases.'
eval "$release_values"

for bin in curl zstd tar make sha256sum awk sed grep find tee getconf install cp basename python3 fdtget fdtput rsync; do
	command -v "$bin" >/dev/null 2>&1 || fail "missing host tool: $bin"
done
[ "$(uname -m)" = 'x86_64' ] || fail 'ImageBuilder archive is Linux x86_64; run this kit on x86_64 Linux/WSL2.'

fetch() {
	local url="$1" dest="$2"
	printf 'Downloading %s\n' "$url"
	curl --fail --location --retry 3 --retry-delay 2 --connect-timeout 20 "$url" -o "$dest"
	[ -s "$dest" ] || fail "empty download: $url"
}

fetch_and_verify() {
	local url="$1" dest="$2" expected="$3" actual
	[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || fail "Invalid SHA-256 for $(basename "$dest")"
	if [ -s "$dest" ] && printf '%s  %s\n' "$expected" "$dest" | sha256sum --check --status; then
		printf 'Reusing SHA-256 verified asset: %s\n' "$(basename "$dest")"
		return
	fi
	fetch "$url" "$dest.part"
	actual="$(sha256sum "$dest.part" | awk '{print $1}')"
	[[ "$actual" == "$expected" ]] || fail "SHA-256 mismatch for $(basename "$dest"): expected $expected, got $actual"
	mv -f "$dest.part" "$dest"
	printf 'SHA-256 verified: %s\n' "$(basename "$dest")"
}

if [ ! -s "$WORK/$IB_ARCHIVE" ]; then
	fetch "$IB_URL" "$WORK/$IB_ARCHIVE"
fi
printf 'Fetching official ImageBuilder checksums...\n'
fetch "https://downloads.openwrt.org/releases/${VERSION}/targets/${TARGET}/${SUBTARGET}/sha256sums" "$WORK/sha256sums-${VERSION}.txt"
IB_SHA256="$(awk -v f="$IB_ARCHIVE" '$2 == f || $2 == "*" f {print $1; exit}' "$WORK/sha256sums-${VERSION}.txt")"
[ -n "$IB_SHA256" ] || fail "ImageBuilder checksum not found in official sha256sums for $IB_ARCHIVE"
printf '%s  %s\n' "$IB_SHA256" "$WORK/$IB_ARCHIVE" | sha256sum -c -

if [ ! -d "$WORK/$IB_NAME" ]; then
	tar --zstd -xf "$WORK/$IB_ARCHIVE" -C "$WORK"
fi
IB="$WORK/$IB_NAME"
[ -f "$IB/Makefile" ] || fail 'ImageBuilder extraction did not produce Makefile.'
[ -f "$IB/repositories" ] || fail 'ImageBuilder repositories file is missing.'
APK_TOOL="$IB/staging_dir/host/bin/apk"
[ -x "$APK_TOOL" ] || fail "ImageBuilder host apk utility not found: $APK_TOOL"
mkdir -p "$IB/dl" "$IB/packages" "$IB/keys" "$OUT"
FIRMWARE_OVERLAY="$(mktemp -d "$WORK/image-overlay.XXXXXXXXXX")"
BACKUP_IN_IMAGE="$FIRMWARE_OVERLAY/etc/openwrt-builder/backup-OpenWrt.tar.gz"
PODKOP_MANAGER="$FIRMWARE_OVERLAY/usr/lib/podkop/sing_box_config_manager.sh"
APK_REFRESH_ROOT=
cleanup() {
    rm -rf -- "$FIRMWARE_OVERLAY"
    if [ -n "$APK_REFRESH_ROOT" ]; then rm -rf -- "$APK_REFRESH_ROOT"; fi
    bash "$ROOT/patch-imagebuilder-dtb.sh" "$IB" restore
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bash "$ROOT/patch-imagebuilder-dtb.sh" "$IB"
stage_netis_overlay "$ROOT/overlay" "$FIRMWARE_OVERLAY" \
    --exclude=/etc/openwrt-builder/backup-OpenWrt.tar.gz \
    --exclude=/usr/lib/podkop/sing_box_config_manager.sh
# Normalize the optional archive before the firmware restores it on first boot.
if [ -s "$BACKUP_ARCHIVE" ]; then
    mkdir -p "$(dirname "$BACKUP_IN_IMAGE")"
    python3 "$ROOT/validate-backup.py" "$BACKUP_ARCHIVE" --sanitize-to "$BACKUP_IN_IMAGE"
    printf 'Optional OpenWrt backup archive will be restored on first boot.\\n'
else
    printf 'No optional OpenWrt backup archive selected.\\n'
fi


printf '\nChecking ImageBuilder profile and package architecture...\n'
make -C "$IB" info | tee "$WORK/imagebuilder-info.txt"
grep -Fq "$PROFILE" "$WORK/imagebuilder-info.txt" || fail "profile $PROFILE not found in this ImageBuilder"
IB_TARGET="$(awk -F '\"' '/^Current Target: /{print $2; exit}' "$WORK/imagebuilder-info.txt")"
IB_PKGARCH="$(awk -F '\"' '/^Current Architecture: /{print $2; exit}' "$WORK/imagebuilder-info.txt")"
[ "$IB_TARGET" = "$TARGET/$SUBTARGET" ] || fail "unexpected ImageBuilder target: '$IB_TARGET' (expected '$TARGET/$SUBTARGET')"
[ "$IB_PKGARCH" = 'aarch64' ] || fail "unexpected ImageBuilder architecture: '$IB_PKGARCH' (expected 'aarch64')"
printf 'Verified ImageBuilder target: %s; ImageBuilder architecture: %s; podkop-engine package architecture: %s\n' "$IB_TARGET" "$IB_PKGARCH" "$PKGARCH"

awk -v prefix="$AWG_FEED_ROOT/" 'index($0, prefix) != 1 { print }' "$IB/repositories" > "$IB/repositories.tmp"
mv "$IB/repositories.tmp" "$IB/repositories"
AWG_ENABLED=0
if has_package amneziawg-tools || has_package kmod-amneziawg ||
   has_package luci-proto-amneziawg || has_package luci-app-amneziawg ||
   has_package luci-i18n-amneziawg-ru; then
    AWG_ENABLED=1
    printf '\nAdding signed AmneziaWG repository...\n'
    fetch_and_verify "$AWG_KEY_URL" "$WORK/awg-openwrt-feed.pem" "$AWG_KEY_SHA256"
    install -m 0644 "$WORK/awg-openwrt-feed.pem" "$IB/keys/awg-openwrt-feed.pem"
    mkdir -p "$FIRMWARE_OVERLAY/etc/apk/keys" "$FIRMWARE_OVERLAY/etc/apk/repositories.d"
    install -m 0644 "$WORK/awg-openwrt-feed.pem" "$FIRMWARE_OVERLAY/etc/apk/keys/awg-openwrt-feed.pem"
    printf '%s\n' "$AWG_FEED_URL" >> "$IB/repositories"
    printf '%s\n' "$AWG_FEED_URL" > "$FIRMWARE_OVERLAY/etc/apk/repositories.d/customfeeds.list"
else
    rm -f "$IB/keys/awg-openwrt-feed.pem" \
        "$FIRMWARE_OVERLAY/etc/apk/keys/awg-openwrt-feed.pem" \
        "$FIRMWARE_OVERLAY/etc/apk/repositories.d/customfeeds.list"
fi

# OpenWrt 25.12 ImageBuilder resolves local APKs by package metadata filename,
# not by the original GitHub release asset name.
rm -f "$IB/packages"/podkop-*.apk "$IB/packages"/luci-app-podkop-*.apk \
    "$IB/packages"/luci-i18n-podkop-ru-*.apk "$IB/packages/packages.adb"
mkdir -p "$WORK/local-apks"
LOCAL_APKS=()

stage_local_apk() {
    local name="$1" base="$2" asset="$3" digest="$4" path
    path="$WORK/local-apks/$asset"
    fetch_and_verify "$base/$asset" "$path" "$digest"
    LOCAL_APKS+=(--expect "$name" "$path")
}

NEEDS_PODKOP=0
if has_package podkop || has_package luci-app-podkop || has_package luci-i18n-podkop-ru; then
    NEEDS_PODKOP=1
    PODKOP_BASE="https://github.com/itdoginfo/podkop/releases/download/$PODKOP_TAG"
    stage_local_apk podkop "$PODKOP_BASE" "$PODKOP_PKG_ASSET" "$PODKOP_PKG_SHA256"
fi
if has_package luci-app-podkop || has_package luci-i18n-podkop-ru; then
    stage_local_apk luci-app-podkop "$PODKOP_BASE" "$PODKOP_LUCI_ASSET" "$PODKOP_LUCI_SHA256"
fi
if has_package luci-i18n-podkop-ru; then
    stage_local_apk luci-i18n-podkop-ru "$PODKOP_BASE" "$PODKOP_RU_ASSET" "$PODKOP_RU_SHA256"
fi
ENGINE_PACKAGE_NAME="${ENGINE_PACKAGE_NAME:-}"
if [ -n "$ENGINE_PACKAGE_NAME" ]; then
    case "$ENGINE_PACKAGE_NAME" in
        podkop-engine|podkop-engine-full) ;;
        *) fail "Unexpected Podkop engine package: $ENGINE_PACKAGE_NAME" ;;
    esac
    engine_base="https://github.com/podkop-net/podkop-engine/releases/download/$ENGINE_TAG"
    stage_local_apk "$ENGINE_PACKAGE_NAME" "$engine_base" "$ENGINE_ASSET" "$ENGINE_SHA256"
    if ! has_package "$ENGINE_PACKAGE_NAME"; then
        SELECTION="${SELECTION:+$SELECTION$'\n'}$ENGINE_PACKAGE_NAME"
        PACKAGES="${PACKAGES:+$PACKAGES }$ENGINE_PACKAGE_NAME"
    fi
fi

LOCAL_MANIFEST="$OUT/verified-release-apks.txt"
if [ "${#LOCAL_APKS[@]}" -gt 0 ]; then
    python3 "$ROOT/normalize-apk-filenames.py" \
        --apk-tool "$APK_TOOL" --target-arch "$PKGARCH" --manifest "$LOCAL_MANIFEST" \
        --output-dir "$IB/packages" "${LOCAL_APKS[@]}"
else
    touch "$LOCAL_MANIFEST"
fi

if [ "$NEEDS_PODKOP" -eq 1 ] && [ -n "$ENGINE_PACKAGE_NAME" ]; then
    python3 "$ROOT/prepare-podkop-config.py" --apk-tool "$APK_TOOL" \
        "$WORK/local-apks/$PODKOP_PKG_ASSET" "$PODKOP_MANAGER"
fi

printf '\nChecking first-boot configuration against the Netis NX31 profile...\n'
[ -s "$OVERLAY_UCI" ] || fail "UCI overlay is missing: $OVERLAY_UCI"
for expected in \
	"list ports 'lan1'" \
	"list ports 'lan2'" \
	"list ports 'lan3'" \
	"option device 'eth1'" \
	"list ipaddr '192.168.11.1/24'" \
	"option start '100'" \
	"option limit '150'" \
	"option leasetime '12h'" \
	"option ssid 'Netis'" \
	"option disabled '1'" \
	"option country 'PA'" \
	"option band '2g'" \
	"option band '5g'" \
	"option channel '1'" \
	"option htmode 'HE20'" \
	"option channel '36'" \
	"option htmode 'HE80'" \
	"uci -q set 'system.@system[0].zonename=Europe/Moscow'" \
	"uci -q set 'system.@system[0].timezone=MSK-3'" \
	"uci -q set 'luci.main.lang=ru'" \
	"uci -q set 'firewall.@defaults[0].flow_offloading=0'" \
	"uci -q set 'firewall.@defaults[0].flow_offloading_hw=0'"; do
	grep -Fq -- "$expected" "$OVERLAY_UCI" || fail "UCI overlay is missing expected setting: $expected"
done
printf 'Verified LAN/WAN, DHCP/Wi-Fi identity, radio bands, timezone, and flow-offload settings.\n'

# The local packages directory is indexed by ImageBuilder itself at image build time.
# Package metadata provides the sing-box capability through podkop-engine.
printf 'Loaded %s explicit package/exclusion entries from packages.txt.\n' "$(printf '%s\n' "$PACKAGES" | awk '{print NF}')"
printf 'Core packages base-files, libc and kernel are version-pinned automatically by ImageBuilder.\n'

printf '\nRefreshing all signed package indexes for OpenWrt %s...\n' "$VERSION"
APK_REFRESH_ROOT="$(mktemp -d "$WORK/apk-refresh.XXXXXXXX")"
APK_META=("$APK_TOOL" --root "$APK_REFRESH_ROOT" --arch "$PKGARCH" \
    --keys-dir "$IB/keys" --cache-dir "$IB/dl" --no-logfile)
"${APK_META[@]}" --repositories-file /dev/null --no-network add --initdb --usermode >/dev/null
if ! "${APK_META[@]}" --repositories-file "$IB/repositories" \
        --timeout 45 --force-refresh update; then
    fail 'A signed package repository could not be refreshed. No cached index substitution was made.'
fi

VERIFY_PACKAGE_ARGS=(--local-manifest "$LOCAL_MANIFEST" --selectors "$PACKAGE_FILE")
if [ "$AWG_ENABLED" -eq 1 ]; then
    AWG_METADATA="$OUT/amneziawg-feed-packages.json"
    "${APK_META[@]}" --repositories-file /dev/null --repository "$AWG_FEED_URL" \
        --no-network query --all-matches --format json --fields name,version,depends \
        --match name amneziawg-tools kmod-amneziawg 'luci-*amneziawg*' > "$AWG_METADATA"
    VERIFY_PACKAGE_ARGS+=(--awg-metadata "$AWG_METADATA")
fi

printf '\nResolving all packages and dependencies before image generation...\n'
make -C "$IB" -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" \
	PROFILE="$PROFILE" \
	PACKAGES="$PACKAGES" \
	STRIP_ABI=1 \
	manifest | tee "$OUT/packages-preflight.manifest"
python3 "$ROOT/check-package-list.py" \
    --exclusions-against "$OUT/packages-preflight.manifest" "$PACKAGE_FILE"
python3 "$ROOT/verify-imagebuilder-packages.py" "$OUT/packages-preflight.manifest" \
    "${VERIFY_PACKAGE_ARGS[@]}"

# Capture the same preflight database with the ABI-suffixed package names used
# in the final firmware manifest. The printable preflight still uses selectors.
PLAN_ROOTS=("$IB"/build_dir/target-*/"root-$TARGET")
[ "${#PLAN_ROOTS[@]}" -eq 1 ] && [ -d "${PLAN_ROOTS[0]}" ] || \
    fail 'expected one ImageBuilder package database after preflight.'
PLAN_MANIFEST="$APK_REFRESH_ROOT/resolved-packages.manifest"
"$APK_TOOL" --root "${PLAN_ROOTS[0]}" --arch "$PKGARCH" --no-logfile \
    --repositories-file /dev/null --no-network \
    query --format json --fields name,version --installed '*' | \
    python3 "$IB/scripts/make-index-json.py" -a "$PKGARCH" -f apk --manifest - \
        > "$PLAN_MANIFEST"

printf '\nBuilding firmware for %s...\n' "$PROFILE"
rm -f "$OUT"/*"$PROFILE"*squashfs-sysupgrade.itb
make -C "$IB" -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" image \
	PROFILE="$PROFILE" \
	PACKAGES="$PACKAGES" \
	FILES="$FIRMWARE_OVERLAY" \
	BIN_DIR="$OUT"
rm -f "$BACKUP_IN_IMAGE"

IMAGES=("$OUT/"*"$PROFILE"*squashfs-sysupgrade.itb)
[ "${#IMAGES[@]}" -eq 1 ] && [ -s "${IMAGES[0]}" ] ||
    fail 'expected one NX31 sysupgrade image.'

FINAL_MANIFESTS=("$OUT/"*"$PROFILE"*.manifest)
[ "${#FINAL_MANIFESTS[@]}" -eq 1 ] && [ -s "${FINAL_MANIFESTS[0]}" ] || \
    fail 'expected one final ImageBuilder package manifest.'
python3 "$ROOT/verify-imagebuilder-packages.py" "$OUT/packages-preflight.manifest" \
    "${VERIFY_PACKAGE_ARGS[@]}" --final-manifest "${FINAL_MANIFESTS[0]}" \
    --resolved-manifest "$PLAN_MANIFEST" \
    | tee "$OUT/critical-package-versions.txt"

FINAL="$OUT/netis-nx31-openwrt-${VERSION}-podkop-amneziawg${BUILD_FLAVOR}-squashfs-sysupgrade.itb"
# Save the final package list and build metadata before organizing the output.
{
    printf '# Mode: ImageBuilder / OpenWrt %s / Netis NX31\n' "$VERSION"
    printf '# Requested selectors. The firmware .manifest lists the installed packages and versions.\n'
    printf '%s\n' "$SELECTION"
} > "$OUT/packages-selected.txt"
cp -f "$WORK/imagebuilder-info.txt" "$OUT/" || true
python3 "$ROOT/organize-output.py" "${IMAGES[0]}" "$FINAL"

printf '\nBUILD SUCCESSFUL\nImage: %s\n' "$FINAL"
printf 'SHA256: '
awk '{print $1}' "$FINAL.sha256"
printf 'Manifest files:\n'
find "$OUT/Reports" -maxdepth 1 -type f -name '*.manifest' -print | sort
