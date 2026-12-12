#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
if [ "$#" -eq 0 ]; then
    exec bash "$(dirname "${BASH_SOURCE[0]}")/run-cli-build.sh" source
fi
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ROOT="$(cd "$(dirname "$0")" && pwd)"
source "$ROOT/versions.conf"
VERSION="$OPENWRT_VERSION"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    VERSION="${NX_CONTROLLER_OPENWRT_VERSION:?Select a stable OpenWrt version for the NX Controller source profile.}"
fi
TARGET='mediatek'
SUBTARGET='filogic'
PROFILE='netis_nx31'
SOURCE_ROOT="$HOME/OpenWrt-Builder-source/netis-nx31"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    SOURCE_ROOT="$HOME/OpenWrt-Builder-source/nx-controller-netis-nx31"
fi
SOURCE_DIR="$SOURCE_ROOT/openwrt-$VERSION"
PACKAGE_FILE="$ROOT/packages.txt"
OVERLAY="$ROOT/overlay"
BACKUP_ARCHIVE="$ROOT/backup/backup-OpenWrt.tar.gz"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then BACKUP_ARCHIVE=""; fi
BACKUP_IN_IMAGE="$OVERLAY/etc/openwrt-builder/backup-OpenWrt.tar.gz"
OUTPUT_ROOT="${OPENWRT_BUILDER_CLI_OUTPUT_ROOT:-$ROOT/output}"
BUILD_FLAVOR=""
if [ -s "$BACKUP_ARCHIVE" ]; then BUILD_FLAVOR="-with-backup"; fi
RUN_PREFIX="openwrt-${VERSION}${BUILD_FLAVOR}_source_"
[[ "$1" == "$RUN_PREFIX"* && "${1#"$RUN_PREFIX"}" =~ ^[0-9a-f]{32}$ ]] ||
    { echo "ERROR: invalid source build run name." >&2; exit 1; }
OUT="$OUTPUT_ROOT/$1"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

source "$ROOT/stage-overlay.sh"
read_netis_wifi_seed
enrollment_profile=
discovery_profile=
case "$#" in
    1) ;;
    2)
        [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] || fail 'NX Controller source build is required for a registration profile.'
        [ -d "$OUTPUT_ROOT" ] && [ ! -L "$OUTPUT_ROOT" ] &&
            [ "$(stat -c '%u:%a' -- "$OUTPUT_ROOT")" = "$(id -u):700" ] ||
            fail 'the NX Controller source build requires an owner-only staging directory for registration profiles.'
        case "$2" in
            --private-enrollment)
                enrollment_profile="$OUTPUT_ROOT/profile.json"
                [ -f "$enrollment_profile" ] && [ ! -L "$enrollment_profile" ] &&
                    [ "$(stat -c '%u:%a' -- "$enrollment_profile")" = "$(id -u):600" ] ||
                    fail 'the private source build requires a regular mode-0600 enrollment file.'
                python3 "$ROOT/validate-enrollment-profile.py" -- "$enrollment_profile"
                ;;
            --public-discovery)
                discovery_profile="$OUTPUT_ROOT/discovery.json"
                [ -f "$discovery_profile" ] && [ ! -L "$discovery_profile" ] &&
                    [ "$(stat -c '%u:%a' -- "$discovery_profile")" = "$(id -u):644" ] ||
                    fail 'the discovery source build requires a regular mode-0644 public profile.'
                python3 "$ROOT/validate-enrollment-profile.py" --discovery -- "$discovery_profile"
                ;;
            *) fail 'invalid NX Controller source build invocation.' ;;
        esac
        ;;
    *) fail 'invalid source build invocation.' ;;
esac

[[ "$VERSION" =~ ^25\.12\.[0-9]+$ ]] || fail "source builds currently support OpenWrt 25.12.x; got $VERSION"
[ "$(uname -m)" = 'x86_64' ] || fail 'OpenWrt source builds require an x86_64 Linux/WSL2 host.'
[ "$(id -u)" -ne 0 ] || fail 'Run the source build as the unprivileged openwrt-builder user.'
[ -f "$PACKAGE_FILE" ] || fail "package list is missing: $PACKAGE_FILE"

FREE_KIB="$(df -Pk "$HOME" | awk 'NR == 2 { print $4 }')"
[[ "$FREE_KIB" =~ ^[0-9]+$ ]] || fail 'could not determine free space in the WSL filesystem.'
FREE_GIB="$(awk -v k="$FREE_KIB" 'BEGIN { printf "%.1f", k / 1048576 }')"
printf 'WSL_SOURCE_FREE_GIB=%s\n' "$FREE_GIB"
[ "$FREE_KIB" -ge 52428800 ] || fail "full source build needs at least 50 GiB free in WSL; available: $FREE_GIB GiB."

mkdir -p "$OUTPUT_ROOT" "$SOURCE_ROOT"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    command -v flock >/dev/null 2>&1 || fail 'The NX Controller source profile requires flock.'
    exec 8>"$SOURCE_ROOT/build.lock"
    flock -n 8 || fail 'An NX Controller source build for Netis NX31 is already running.'
fi
[ ! -e "$OUT" ] || fail "output folder already exists: $OUT"
mkdir -p "$OUT"
cleanup() {
    local result=$?
    rm -f -- "$BACKUP_IN_IMAGE" "$(dirname "$BACKUP_IN_IMAGE")/netis-personal"
    if [ -n "${package_temp:-}" ]; then
        rm -f -- "$package_temp"
    fi
    if [[ "${isolated_buildroot:-}" == "$SOURCE_ROOT"/.build-?????????? ]]; then
        if [ -z "$enrollment_profile" ] && [ "$result" -ne 0 ] &&
            [ -z "$WIFI_FLAVOR" ] &&
            [ "${NX_CONTROLLER_KEEP_FAILED_BUILDROOT:-0}" = 1 ]; then
            printf 'Failed Netis source build retained at %s\n' "$isolated_buildroot" >&2
            return
        fi
        rm -rf -- "$isolated_buildroot"
        return
    fi
    if [ -n "${go_recipe_overridden:-}" ]; then
        git -C "$SOURCE_DIR/feeds/packages" restore --source=HEAD --worktree -- lang/golang
    fi
    if [ -n "${source_install_helper:-}" ]; then
        python3 "$source_install_helper" --restore "$SOURCE_DIR"
    fi
    if [ -n "${nx31_dts_patch:-}" ] &&
        git -C "$SOURCE_DIR" apply --reverse --check "$nx31_dts_patch" 2>/dev/null; then
        git -C "$SOURCE_DIR" apply --reverse "$nx31_dts_patch"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in awk bash curl df find git make md5sum nproc python3 rsync sha256sum tar tee zstd; do
    command -v "$tool" >/dev/null 2>&1 || fail "required Linux tool is missing: $tool"
done
chmod +x "$ROOT/check-config.sh"
"$ROOT/check-config.sh" source

SELECTION="$(python3 "$ROOT/check-package-list.py" --selectors "$PACKAGE_FILE")"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    # APK treats the iproute2 variants as conflicting providers of ip.
    # The service requires the full variant for the routing policy.
    SELECTION="$(sed '/^ip-tiny$/d' <<< "$SELECTION")"
    if ! grep -Fxq -- '-ip-tiny' <<< "$SELECTION"; then
        SELECTION="${SELECTION:+$SELECTION$'\n'}-ip-tiny"
    fi
    for package in kmod-wireguard wireguard-tools ip-full luci-ssl nx-agent luci-app-nx-agent luci-i18n-nx-agent-ru nx-wireguard-openwrt; do
        if grep -Fxq -- "-$package" <<< "$SELECTION"; then
            fail "$package is required by the NX Controller source profile."
        fi
        if ! grep -Fxq -- "$package" <<< "$SELECTION"; then
            SELECTION="${SELECTION:+$SELECTION$'\n'}$package"
        fi
    done
fi
package_temp="$(mktemp)"
PACKAGE_FILE="$package_temp"
printf '%s\n' "$SELECTION" > "$PACKAGE_FILE"

# These components are optional. Ignore the historical versions.conf values
# when the resolver does not select a component for this build.
unset PODKOP_TAG PODKOP_COMMIT ENGINE_TAG ENGINE_COMMIT ENGINE_PACKAGE_NAME \
    AWG_TAG AWG_COMMIT AWG_SOURCE_REF AWG_SOURCE_WORKFLOW
release_values="$(python3 "$ROOT/resolve-build-releases.py" --mode source \
    --version "$VERSION" --packages "$PACKAGE_FILE")" ||
    fail 'Could not resolve current compatible third-party releases.'
eval "$release_values"
if [ -n "${ENGINE_PACKAGE_NAME:-}" ] && ! grep -Fxq "$ENGINE_PACKAGE_NAME" "$PACKAGE_FILE"; then
    printf '%s\n' "$ENGINE_PACKAGE_NAME" >> "$PACKAGE_FILE"
fi

source "$ROOT/build-source-config.sh"

ARCH_PACKAGES="$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\([^"]*\)"$/\1/p' "$SOURCE_DIR/.config")"
[[ "$ARCH_PACKAGES" =~ ^[a-z0-9_][a-z0-9_-]*$ ]] || fail 'Target package architecture was not found.'
grep -Fqx 'CONFIG_SIGNED_PACKAGES=y' .config || fail 'The source build must sign its local package repository.'
source_install_helper="$ROOT/apply-source-package-install.py"
python3 "$source_install_helper" "$SOURCE_DIR"

export OPENWRT_BUILDER_SOURCE_INSTALL="$ROOT/install-source-packages.sh"
export OPENWRT_BUILDER_SOURCE_APK_MANIFEST="$OUT/packages-source-resolved.manifest"

if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ]; then
    export OPENWRT_BUILDER_SOURCE_APK_KEYS="$official_imagebuilder_keys"
    export OPENWRT_BUILDER_SOURCE_APK_CACHE="$SOURCE_ROOT/official-kernel/apk-cache-$VERSION-$TARGET-$SUBTARGET"
    export OPENWRT_BUILDER_SOURCE_APK_REPOSITORIES="$OUT/official-package-repositories.txt"

    # Legacy source mode keeps official user-space packages and local kmods.
    official_downloads="https://downloads.openwrt.org/releases/$VERSION"
    official_user_repositories=("$official_downloads/targets/$TARGET/$SUBTARGET/packages/packages.adb")
    for feed in base luci packages routing telephony video; do
        official_user_repositories+=("$official_downloads/packages/$ARCH_PACKAGES/$feed/packages.adb")
    done
    for repository in "${official_user_repositories[@]}"; do
        grep -Fxq -- "$repository" "$official_imagebuilder_repositories" ||
            fail "The verified reference does not list the expected repository: $repository"
    done
    printf '%s\n' "${official_user_repositories[@]}" > "$OPENWRT_BUILDER_SOURCE_APK_REPOSITORIES"
fi

CPU_COUNT="$(nproc)"
MEMORY_MIB="$(awk '/MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
MEMORY_PER_JOB=2048
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] && [ "${NX_CONTROLLER_FULL_CPU:-0}" = 1 ]; then
    MEMORY_PER_JOB=1400
fi
JOBS=$((MEMORY_MIB / MEMORY_PER_JOB))
[ "$JOBS" -ge 1 ] || JOBS=1
[ "$JOBS" -le "$CPU_COUNT" ] || JOBS="$CPU_COUNT"
printf 'Source build parallelism: %s job(s), %s CPU(s), %s MiB RAM.\n' "$JOBS" "$CPU_COUNT" "$MEMORY_MIB"
export DOWNLOAD_MIRROR="${DOWNLOAD_MIRROR:-https://sources.openwrt.org}"
export CURL_OPTIONS="${CURL_OPTIONS:---speed-limit 1 --speed-time 45}"
printf '\nDownloading source archives required by the selected configuration...\n'
make download -j"$JOBS"

BIN_DIR="$SOURCE_DIR/bin/targets/$TARGET/$SUBTARGET"
# Only publish files regenerated for this run in the managed buildroot.
rm -f -- "$BIN_DIR/"*"$PROFILE"* "$BIN_DIR/"*.manifest
printf '\nCompiling OpenWrt, kernel, bootloader and selected packages from source...\n'
make -j"$JOBS" || {
    build_status=$?
    if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] && [ "${NX_CONTROLLER_KEEP_FAILED_BUILDROOT:-0}" = 1 ]; then
        printf '\nRetrying package/install with verbose diagnostics...\n' >&2
        make -j1 V=s package/install || true
    fi
    exit "$build_status"
}
if [ "$cronet_source_required" = 1 ]; then
    [ -s "$OUT/cronet-link.json" ] || fail 'The Netis image build did not prove that NaiveProxy linked source-built Cronet.'
fi

[ -d "$BIN_DIR" ] || fail "build output directory was not created: $BIN_DIR"
shopt -s nullglob
MANIFESTS=("$BIN_DIR/"*.manifest)
[ "${#MANIFESTS[@]}" -eq 1 ] || fail "expected one firmware package manifest; found ${#MANIFESTS[@]}."
MANIFEST="${MANIFESTS[0]}"
[ -s "$MANIFEST" ] || fail "firmware package manifest is empty."
[ -s "$OPENWRT_BUILDER_SOURCE_APK_MANIFEST" ] ||
    fail 'The signed source package installation did not produce a manifest.'
diff -u <(LC_ALL=C sort "$OPENWRT_BUILDER_SOURCE_APK_MANIFEST") <(LC_ALL=C sort "$MANIFEST") ||
    fail 'Final firmware packages differ from the resolved source installation.'
printf 'Verified all installed package versions against the source image manifest.\n'
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    verify_local_kernel "$MANIFEST" | tee "$OUT/kernel-build-info.txt"
else
    verify_built_kernel "$MANIFEST" | tee "$OUT/kernel-build-info.txt"
fi

# Read the same installed package database OpenWrt uses for its manifest.
# Its normalizer uses APK tags to recover package names used as selectors.
ROOTFS=("$SOURCE_DIR/build_dir"/target-*/"root.orig-$TARGET")
[ "${#ROOTFS[@]}" -eq 1 ] && [ -d "${ROOTFS[0]}" ] ||
    fail "expected one source rootfs package database for $TARGET."
assembled_enrollment="${ROOTFS[0]%/*}/root-$TARGET/etc/nx-enrollment/profile.json"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    grep -aFq 'could not start cron job for' "${ROOTFS[0]%/*}/root-$TARGET/bin/busybox" ||
        fail 'The Netis image is missing the NX cron logging fix.'
fi
if [ -n "$enrollment_profile" ]; then
    [ -f "$assembled_enrollment" ] && [ ! -L "$assembled_enrollment" ] &&
        [ "$(stat -c '%a' -- "$assembled_enrollment")" = 600 ] &&
        cmp -s -- "$enrollment_profile" "$assembled_enrollment" ||
        fail 'the assembled firmware is missing the private enrollment profile or its mode is wrong.'
else
    [ ! -e "$assembled_enrollment" ] && [ ! -L "$assembled_enrollment" ] ||
        fail 'an enrollment profile appeared in a general-distribution image.'
fi
assembled_discovery="${ROOTFS[0]%/*}/root-$TARGET/etc/nx-discovery/profile.json"
if [ -n "$discovery_profile" ]; then
    [ -f "$assembled_discovery" ] && [ ! -L "$assembled_discovery" ] &&
        [ "$(stat -c '%a' -- "$assembled_discovery")" = 644 ] &&
        cmp -s -- "$discovery_profile" "$assembled_discovery" ||
        fail 'the assembled firmware is missing the public discovery profile or its mode is wrong.'
else
    [ ! -e "$assembled_discovery" ] && [ ! -L "$assembled_discovery" ] ||
        fail 'a discovery profile appeared in a build without discovery enabled.'
fi
assembled_wireless="${ROOTFS[0]%/*}/root-$TARGET/etc/config/wireless"
[ -f "$assembled_wireless" ] && [ ! -L "$assembled_wireless" ] &&
    cmp -s -- "$ROOT/overlay/etc/config/wireless" "$assembled_wireless" ||
    fail 'the firmware is missing the credential-free factory Wi-Fi configuration.'
verify_netis_wifi_seed "${ROOTFS[0]%/*}/root-$TARGET"
HOST_BIN="$SOURCE_DIR/staging_dir/host/bin"
NORMALIZED_MANIFEST="$OUT/.normalized-packages.manifest"
"$HOST_BIN/fakeroot" "$HOST_BIN/apk" --root "${ROOTFS[0]}" --no-logfile \
    --no-network --repositories-file /dev/null \
    query --format json --fields name,version,tags --installed '*' |
    python3 "$SOURCE_DIR/scripts/make-index-json.py" -a "$ARCH_PACKAGES" -f apk --manifest - \
        > "$NORMALIZED_MANIFEST"
python3 "$ROOT/check-package-list.py" --selection-against "$NORMALIZED_MANIFEST" "$PACKAGE_FILE"
if [ -n "${ENGINE_PACKAGE_NAME:-}" ]; then
    grep -Fxq "$ENGINE_PACKAGE_NAME - ${ENGINE_TAG#v}" "$NORMALIZED_MANIFEST" ||
        fail "The resulting image does not contain $ENGINE_PACKAGE_NAME ${ENGINE_TAG#v}."
fi
if [ -n "${PODKOP_TAG:-}" ]; then
    podkop_version="$(awk -F ' - ' '$1 == "podkop" { print $2 }' "$NORMALIZED_MANIFEST")"
    case "$podkop_version" in
        "${PODKOP_TAG#v}"|"${PODKOP_TAG#v}"-r[0-9]*) ;;
        *) fail "The resulting image does not contain Podkop ${PODKOP_TAG#v}." ;;
    esac
fi
if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ] && grep -q '^kmod-amneziawg - ' "$NORMALIZED_MANIFEST"; then
    python3 "$ROOT/verify-awg-source.py" --apk-tool "$HOST_BIN/apk" --version "$VERSION" \
        --asset "$AWG_KMOD_ASSET" --sha256 "$AWG_KMOD_SHA256" --manifest "$MANIFEST"
fi
rm -f "$NORMALIZED_MANIFEST"
cp -a "$MANIFEST" "$OUT/"

ARTIFACTS=("$BIN_DIR/"*"$PROFILE"*)
[ "${#ARTIFACTS[@]}" -gt 0 ] || fail "no NX31 build artifacts were created."
for artifact in "${ARTIFACTS[@]}"; do [ -f "$artifact" ] && cp -a "$artifact" "$OUT/"; done

SYSUPGRADE_IMAGES=("$OUT/"*"$PROFILE"*squashfs-sysupgrade.itb)
[ "${#SYSUPGRADE_IMAGES[@]}" -eq 1 ] || fail "expected one NX31 sysupgrade ITB image; found ${#SYSUPGRADE_IMAGES[@]}."
[ -s "${SYSUPGRADE_IMAGES[0]}" ] || fail "NX31 sysupgrade image is empty."
DISCOVERY_FLAVOR=
if [ -n "$discovery_profile" ]; then DISCOVERY_FLAVOR=-nx-discovery; fi
FINAL="$OUT/netis-nx31-openwrt-$VERSION-podkop-amneziawg$BUILD_FLAVOR$DISCOVERY_FLAVOR$WIFI_FLAVOR-squashfs-sysupgrade.itb"

{
    printf '# Mode: OpenWrt source build / OpenWrt %s / Netis NX31\n' "$VERSION"
    printf '# Requested selectors. The firmware .manifest lists the installed packages and versions.\n'
    printf '%s\n' "$SELECTION"
} > "$OUT/packages-selected.txt"
cp "$SOURCE_DIR/.config" "$OUT/build-config.txt"
{
    printf 'Build method: OpenWrt full source tree\n'
    printf 'OpenWrt tag: v%s\n' "$VERSION"
    printf 'OpenWrt commit: %s\n' "$(git -C "$SOURCE_DIR" rev-parse HEAD)"
    printf 'Target/profile: %s/%s/%s\n' "$TARGET" "$SUBTARGET" "$PROFILE"
    if [ -n "$WIFI_FLAVOR" ]; then printf 'Embedded Wi-Fi credential: private\n'; fi
    if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
        printf 'Source profile: nx-controller\n'
        printf 'Base source and kernel: OpenWrt v%s (local kernel ABI verified)\n' "$VERSION"
        printf 'Root filesystem packages: local signed source-built APK repository only\n'
        printf 'Embedded settings archive: none\n'
        if [ -n "$enrollment_profile" ]; then
            printf 'Embedded NX enrollment profile: per-device\n'
        fi
        if [ -n "$discovery_profile" ]; then
            printf 'Embedded NX discovery profile: controller public parameters\n'
            profile_checksum=$(sha256sum -- "$assembled_discovery")
            printf 'NX pairing profile SHA-256: %s\n' "${profile_checksum%% *}"
        fi
    else
        printf 'Base source and kernel: OpenWrt v%s (official kernel ABI verified)\n' "$VERSION"
        printf 'Root filesystem packages: fresh signed OpenWrt repositories and selected source-built packages\n'
    fi
    printf 'Source package feeds: %s\n' "$STABLE_FEED_BRANCH"
    if [ -n "${PODKOP_SOURCE:-}" ]; then
        printf 'Podkop tag: %s\n' "$PODKOP_TAG"
        printf 'Podkop commit: %s\n' "$PODKOP_COMMIT"
    fi
    if [ -n "${AWG_SOURCE:-}" ]; then
        printf 'AmneziaWG compatible feed: %s\n' "$AWG_TAG"
        printf 'AmneziaWG source ref: %s\n' "$AWG_SOURCE_REF"
        printf 'AmneziaWG commit: %s\n' "$AWG_COMMIT"
        if [ -n "${AWG_SOURCE_WORKFLOW:-}" ]; then printf 'AmneziaWG release workflow: %s\n' "$AWG_SOURCE_WORKFLOW"; fi
    fi
    if [ -n "${ENGINE_SOURCE:-}" ]; then
        printf 'Podkop engine package: %s\n' "$ENGINE_PACKAGE_NAME"
        printf 'Podkop engine tag: %s\n' "$ENGINE_TAG"
        printf 'Podkop engine commit: %s\n' "$ENGINE_COMMIT"
        printf 'Go recipe commit: %s\n' "$go_commit"
        if [ -n "${PODKOP_ENGINE_LLD:-}" ]; then
            printf 'NaiveProxy linker: %s\n' "$("$PODKOP_ENGINE_LLD" --version)"
        fi
        if [ "$cronet_source_required" = 1 ]; then
            printf 'NaiveProxy Cronet source and link reports: cronet-source.json, cronet-link.json\n'
        fi
    fi
    printf '\nSelected VPN packages actually installed:\n'
    grep -E '^(podkop|podkop-engine(-full)?|luci-app-podkop|luci-i18n-podkop-ru|kmod-amneziawg|amneziawg-tools|luci-proto-amneziawg|luci-app-amneziawg|luci-i18n-amneziawg-ru) - ' \
        "$MANIFEST" || true
    for feed in packages luci routing telephony video; do
        feed_dir="$SOURCE_DIR/feeds/$feed"
        if [ -d "$feed_dir/.git" ]; then printf 'Feed %s commit: %s\n' "$feed" "$(git -C "$feed_dir" rev-parse HEAD)"; fi
    done
} > "$OUT/source-build-info.txt"
python3 "$ROOT/organize-output.py" "${SYSUPGRADE_IMAGES[0]}" "$FINAL"
printf '\nBUILD SUCCESSFUL\nImage: %s\n' "$FINAL"
printf 'SHA256: %s\n' "$(awk '{print $1}' "$FINAL.sha256")"
printf 'Output folder: %s\n' "$OUT"
