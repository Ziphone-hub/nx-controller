#!/usr/bin/env bash
# Called by OpenWrt's package/install target under fakeroot.
set -euo pipefail

apk="$1"
target_root="$2"
topdir="$3"
local_packages="$4"
architecture="$5"
install_list="$6"
libc_version="$7"
kernel_version="$8"

keys="$(mktemp -d)"
trap 'rm -rf -- "$keys"' EXIT
apk_args=(--root "$target_root" --arch "$architecture" --keys-dir "$keys"
    --no-logfile --preserve-env --timeout 45)
packages=()
read -r -a packages < "$install_list"
packages+=("libc=$(cat "$libc_version")" "kernel=$(cat "$kernel_version")")

if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    if [ ! -s "$local_packages/packages.adb" ]; then
        printf 'ERROR: the local source-built APK index is missing: %s/packages.adb\n' "$local_packages" >&2
        exit 1
    fi
    cp "$topdir/public-key.pem" "$keys/"
    printf '\nInstalling rootfs exclusively from signed local source-built packages...\n'
    "$apk" "${apk_args[@]}" --no-cache --repositories-file /dev/null --no-network \
        --repository "file://$local_packages/packages.adb" \
        add --initdb --no-scripts "${packages[@]}"
else
    cp "$topdir/public-key.pem" "$OPENWRT_BUILDER_SOURCE_APK_KEYS"/openwrt-*.pem "$keys/"
    mkdir -p "$OPENWRT_BUILDER_SOURCE_APK_CACHE"
    apk_args+=(--cache-dir "$OPENWRT_BUILDER_SOURCE_APK_CACHE")
    official_repository_args=(--repositories-file "$OPENWRT_BUILDER_SOURCE_APK_REPOSITORIES")

    printf '\nRefreshing signed official user-space package indexes before source image assembly...\n'
    "$apk" "${apk_args[@]}" --repositories-file /dev/null --no-network add --initdb --no-scripts
    if ! "$apk" "${apk_args[@]}" "${official_repository_args[@]}" --force-refresh update; then
        echo 'ERROR: A signed official package repository could not be refreshed.' >&2
        exit 1
    fi

    # Kernel modules are available from the source build's signed local repository.
    "$apk" "${apk_args[@]}" "${official_repository_args[@]}" \
        --repository "file://$local_packages/packages.adb" \
        add --upgrade --no-scripts "${packages[@]}"
fi

"$apk" "${apk_args[@]}" --repositories-file /dev/null --no-network list --quiet --manifest |
    LC_ALL=C sort | sed 's/ / - /' > "$OPENWRT_BUILDER_SOURCE_APK_MANIFEST"
test -s "$OPENWRT_BUILDER_SOURCE_APK_MANIFEST"
