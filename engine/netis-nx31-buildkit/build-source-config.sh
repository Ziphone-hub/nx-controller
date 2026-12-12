# Sourced by build-source.sh after checking the host and package list.

clone_tagged() {
    local url="$1" ref="$2" destination="$3" actual
    if [ ! -e "$destination" ]; then
        printf 'Cloning %s at tag %s...\n' "$url" "$ref"
        git clone --depth 1 --branch "$ref" --single-branch "$url" "$destination"
    fi
    [ -d "$destination/.git" ] || fail "Incomplete source checkout: $destination"
    actual="$(git -C "$destination" rev-parse --verify "refs/tags/$ref^{commit}" 2>/dev/null || true)"
    [ -n "$actual" ] && [ "$actual" = "$(git -C "$destination" rev-parse HEAD)" ] ||
        fail "Source checkout does not match tag $ref: $destination"
    printf 'Using %s at %s\n' "$ref" "$actual"
}

clone_resolved() {
    local url="$1" commit="$2" destination="$3" actual
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid source commit for $url."
    if [ ! -e "$destination" ]; then
        git init -q "$destination"
    fi
    [ -d "$destination/.git" ] || fail "Incomplete source checkout: $destination"
    actual="$(git -C "$destination" rev-parse --verify HEAD 2>/dev/null || true)"
    if [ "$actual" != "$commit" ]; then
        git -C "$destination" fetch --depth 1 "$url" "$commit"
        git -C "$destination" checkout --quiet --detach "$commit"
    fi
    git -C "$destination" diff --quiet "$commit" -- ||
        fail "Local changes in resolved source checkout: $destination"
    printf 'Using %s commit %s\n' "$url" "$commit"
}

# Keep toolchain and kernel build artifacts reusable when VPN packages change.
SOURCE_DIR="$SOURCE_ROOT/openwrt-$VERSION-stage44"
previous_buildroot="$SOURCE_ROOT/openwrt-$VERSION-stage39-0.7.24-v1.14.4-r28"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] || [ -n "$WIFI_FLAVOR" ]; then
    isolated_buildroot="$(mktemp -d "$SOURCE_ROOT/.build-XXXXXXXXXX")"
    SOURCE_DIR="$isolated_buildroot/openwrt-$VERSION"
elif [ ! -e "$SOURCE_DIR" ] && [ -d "$previous_buildroot/.git" ]; then
    SOURCE_DIR="$previous_buildroot"
fi
clone_tagged https://github.com/openwrt/openwrt.git "v$VERSION" "$SOURCE_DIR"
cd "$SOURCE_DIR"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    # Share verified source archives only. APKs, indexes and toolchain output
    # start empty in each strict build.
    mkdir -p "$SOURCE_ROOT/dl"
    ln -s "$SOURCE_ROOT/dl" dl
    install -m 0644 "$ROOT/patches/800-crond-job-start-debug.patch" package/utils/busybox/patches/
fi
[ -x ./scripts/feeds ] || fail 'OpenWrt source checkout is missing scripts/feeds.'
[ -s feeds.conf.default ] || fail 'OpenWrt source checkout is missing feeds.conf.default.'

# U-Boot uses a single LEB for the environment. The redundant NVMEM layouts
# read the full UBI volumes when checking CRC, including the unused padding.
# Keep both volumes available to U-Boot and fw_printenv.
nx31_dts_patch="$ROOT/patches/netis-nx31-ubootenv-layout.patch"
if git apply --check "$nx31_dts_patch" 2>/dev/null; then
    git apply "$nx31_dts_patch"
elif ! git apply --reverse --check "$nx31_dts_patch" 2>/dev/null; then
    fail "The NX31 U-Boot environment layout patch does not match OpenWrt $VERSION."
fi
printf 'NX31 device tree: disabled NVMEM parsing for ubootenv and ubootenv2.\n'

if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ]; then
    source "$ROOT/prepare-official-kernel.sh"
    prepare_official_kernel
fi

verify_local_kernel() {
    local manifest="$1" built_version kernel_release built_abi
    built_version="$(awk '$1 == "kernel" { print $3 }' "$manifest")"
    [[ "$built_version" =~ ^([0-9]+\.[0-9]+\.[0-9]+)~([0-9a-f]{32})-r[0-9]+$ ]] ||
        fail "Unexpected locally built kernel package: $built_version."
    kernel_release="${BASH_REMATCH[1]}"
    built_abi="${BASH_REMATCH[2]}"
    local -a kernel_builds=(build_dir/target-*/linux-"$TARGET"_"$SUBTARGET"/linux-"$kernel_release")
    [ "${#kernel_builds[@]}" -eq 1 ] && [ -f "${kernel_builds[0]}/.vermagic" ] ||
        fail 'Cannot identify the locally compiled kernel ABI.'
    [ "$(cat "${kernel_builds[0]}/.vermagic")" = "$built_abi" ] ||
        fail "The local kernel ABI differs from the firmware manifest: $built_version."
    cp "${kernel_builds[0]}/.config.modules.save" "$OUT/kernel-config.txt"
    printf 'Kernel package: %s\nKernel ABI: %s (local source build)\n' "$built_version" "$built_abi"
}

# Keep recipe adaptations out of the original tagged checkouts.
LOCAL_FEEDS="$SOURCE_DIR/.builder-feeds"
ENGINE_PACKAGE="$LOCAL_FEEDS/podkopengine/podkop-engine"
rm -f .config
if [ -d package/feeds ]; then
    ./scripts/feeds uninstall -a
fi
STABLE_FEED_BRANCH="openwrt-${VERSION%.*}"
feeds=(packages luci routing telephony video)
: > feeds.conf
for feed in "${feeds[@]}"; do
    # Use this OpenWrt series' current package branch. The base system,
    # kernel sources and verified kernel ABI still come from the release.
    upstream="$(awk -v name="$feed" '$1 == "src-git" && $2 == name {print $3}' feeds.conf.default)"
    upstream="${upstream%%^*}"
    [[ "$upstream" =~ ^https://(git\.openwrt\.org|github\.com)/[A-Za-z0-9_./-]+\.git$ ]] ||
        fail "Unexpected source feed URL for $feed: $upstream"
    printf 'src-git %s %s;%s\n' "$feed" "$upstream" "$STABLE_FEED_BRANCH" >> feeds.conf
done

if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    for package in nx-agent luci-app-nx-agent nx-wireguard-openwrt; do
        [ -s "$ROOT/package/$package/Makefile" ] || fail "The $package package recipe is missing."
        mkdir -p "$LOCAL_FEEDS/nxcontroller/$package"
        rsync -a --delete "$ROOT/package/$package/" "$LOCAL_FEEDS/nxcontroller/$package/"
    done
    bash "$ROOT/stage-nx-agent-source.sh" "${NX_AGENT_SOURCE_DIR:-$ROOT/../../nx-controller}" \
        "$LOCAL_FEEDS/nxcontroller/nx-agent/src" || fail 'Cannot stage the NX Agent registration sources.'
    bash "$ROOT/stage-nx-agent-source.sh" "${NX_AGENT_SOURCE_DIR:-$ROOT/../../nx-controller}" \
        "$LOCAL_FEEDS/nxcontroller/nx-wireguard-openwrt/src" nx-wireguard || fail 'Cannot stage the service WireGuard sources.'
    printf 'src-link nxcontroller %s/nxcontroller\n' "$LOCAL_FEEDS" >> feeds.conf
    feeds+=(nxcontroller)
fi

if [ -n "${PODKOP_TAG:-}" ]; then
    [[ "$PODKOP_TAG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Invalid Podkop source tag: $PODKOP_TAG"
    PODKOP_SOURCE="$SOURCE_ROOT/podkop-${PODKOP_TAG#v}"
    clone_resolved https://github.com/itdoginfo/podkop.git "$PODKOP_COMMIT" "$PODKOP_SOURCE"
    mkdir -p "$LOCAL_FEEDS/podkop/podkop" "$LOCAL_FEEDS/podkop/luci-app-podkop"
    rsync -a --delete "$PODKOP_SOURCE/podkop/" "$LOCAL_FEEDS/podkop/podkop/"
    rsync -a --delete "$PODKOP_SOURCE/luci-app-podkop/" "$LOCAL_FEEDS/podkop/luci-app-podkop/"
    python3 "$ROOT/prepare-source-packages.py" "$LOCAL_FEEDS/podkop" "$ENGINE_PACKAGE_NAME"
    export PODKOP_VERSION="${PODKOP_TAG#v}"
    printf 'src-link podkop %s/podkop\n' "$LOCAL_FEEDS" >> feeds.conf
    feeds+=(podkop)
fi

if [ -n "${AWG_TAG:-}" ]; then
    AWG_SOURCE="$SOURCE_ROOT/awg-openwrt-$AWG_COMMIT"
    clone_resolved https://github.com/2Grey/awg-openwrt.git "$AWG_COMMIT" "$AWG_SOURCE"
    printf 'src-link amneziawg %s\n' "$AWG_SOURCE" >> feeds.conf
    feeds+=(amneziawg)
fi

cronet_source_required=0
if [ -n "${ENGINE_PACKAGE_NAME:-}" ]; then
    [[ "$ENGINE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$ ]] || fail "Invalid Podkop engine tag: $ENGINE_TAG"
    ENGINE_SOURCE="$SOURCE_ROOT/podkop-engine-$ENGINE_TAG"
    clone_resolved https://github.com/podkop-net/podkop-engine.git "$ENGINE_COMMIT" "$ENGINE_SOURCE"
    mkdir -p "$ENGINE_PACKAGE"
    rsync -a --delete "$ENGINE_SOURCE/openwrt/podkop-engine/" "$ENGINE_PACKAGE/"
    # Follow the upstream source recipe for this exact release.
    ENGINE_VERSION="${ENGINE_TAG#v}"
    ENGINE_VERSION="${ENGINE_VERSION%-r*}"
    ENGINE_LINE="${ENGINE_VERSION%.*}"
    ENGINE_RELEASE="${ENGINE_TAG##*-r}"
    ENGINE_LINE_KEY="${ENGINE_LINE//./_}"
    ENGINE_RELEASE_INFO="$(
        source "$ENGINE_SOURCE/versions.env"
        version_key="SB_${ENGINE_LINE_KEY}_VERSION"
        hash_key="SB_${ENGINE_LINE_KEY}_HASH"
        release_key="SB_${ENGINE_LINE_KEY}_RELEASE"
        printf '%s %s %s %s %s\n' "${!version_key:-}" "${!hash_key:-}" \
            "${!release_key:-}" "$GOLANG_FEED_REPO" "$GOLANG_FEED_COMMIT"
    )"
    read -r sb_version sb_hash sb_release go_repo go_commit <<< "$ENGINE_RELEASE_INFO"
    [ "$sb_version" = "$ENGINE_VERSION" ] && [ "$sb_release" = "$ENGINE_RELEASE" ] ||
        fail "Podkop engine release metadata does not match $ENGINE_TAG."
    [[ "$sb_hash" =~ ^[0-9a-f]{64}$ && "$go_commit" =~ ^[0-9a-f]{40}$ ]] ||
        fail 'Podkop engine source archive hash or Go recipe commit is invalid.'
    [ "$go_repo" = 'https://github.com/openwrt/packages.git' ] ||
        fail "Unexpected Go recipe repository: $go_repo"
    mkdir -p "$ENGINE_PACKAGE/patches"
    cp "$ENGINE_SOURCE/patches/v$ENGINE_LINE/"*.patch "$ENGINE_PACKAGE/patches/"
    printf 'SB_VERSION:=%s\nSB_HASH:=%s\nSB_RELEASE:=%s\n' \
        "$sb_version" "$sb_hash" "$sb_release" > "$ENGINE_PACKAGE/version.mk"

    if [ "$ENGINE_PACKAGE_NAME" = podkop-engine-full ] &&
        [ -s "$ENGINE_PACKAGE/naive.pkgarchs" ] &&
        grep -Fwq aarch64_cortex-a53 "$ENGINE_PACKAGE/naive.pkgarchs"; then
        linker="${PODKOP_ENGINE_LLD:-/usr/lib/llvm-19/bin/ld.lld}"
        [ -x "$linker" ] ||
            fail 'podkop-engine-full with NaiveProxy requires LLVM lld 19 or newer (Ubuntu package: lld-19).'
        linker_version="$("$linker" --version)"
        [[ "$linker_version" =~ LLD[[:space:]]+([0-9]+) && "${BASH_REMATCH[1]}" -ge 19 ]] ||
            fail "NaiveProxy requires LLVM lld 19 or newer. Found: $linker_version"
        export PODKOP_ENGINE_LLD="$linker"
        if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
            python3 "$ROOT/prepare-cronet-source.py" "$ENGINE_PACKAGE" "$sb_version" "$sb_hash" \
                "$HOME/OpenWrt-Builder-source/nx-controller-cronet" "$OUT"
            [ -s "$OUT/cronet-source.json" ] || fail 'The Cronet source build did not produce its report.'
            cronet_source_required=1
        fi
    elif [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] && [ "$ENGINE_PACKAGE_NAME" = podkop-engine-full ]; then
        fail "$ENGINE_PACKAGE_NAME $ENGINE_TAG does not enable NaiveProxy for aarch64_cortex-a53."
    fi
    printf 'src-link podkopengine %s/podkopengine\n' "$LOCAL_FEEDS" >> feeds.conf
fi

# An older managed build may have left these pinned Go recipes in the feed.
# Restore the branch copy before updating its fast-forward changes.
if [ -d feeds/packages/.git ]; then
    git -C feeds/packages restore --source=HEAD --worktree -- lang/golang
fi
printf '\nRefreshing OpenWrt source package feeds on %s...\n' "$STABLE_FEED_BRANCH"
./scripts/feeds update "${feeds[@]}"
if [ -n "${ENGINE_SOURCE:-}" ]; then
    printf 'Preparing upstream engine Go build recipes at %s\n' "$go_commit"
    if ! git -C feeds/packages cat-file -e "$go_commit:lang/golang/golang-package.mk" 2>/dev/null; then
        git -C feeds/packages fetch --depth 1 "$go_repo" "$go_commit"
    fi
    git -C feeds/packages restore --source="$go_commit" --worktree -- lang/golang
    go_recipe_overridden=1
    ./scripts/feeds update -i packages
    ./scripts/feeds update podkopengine
fi

requested=()
excluded=()
while IFS= read -r package || [ -n "$package" ]; do
    package="${package%%#*}"
    read -r package extra <<< "$package"
    [ -n "$package" ] || continue
    [[ -z "$extra" && "$package" =~ ^-?[A-Za-z0-9][A-Za-z0-9+_.-]*$ ]] || fail "Invalid package selector: $package"
    if [[ "$package" == -* ]]; then
        excluded+=("${package#-}")
    else
        requested+=("$package")
    fi
done < "$PACKAGE_FILE"
printf '\nInstalling the selected source recipes and their dependencies...\n'
if [ "${#requested[@]}" -gt 0 ]; then
    ./scripts/feeds install "${requested[@]}"
fi

cat > .config <<'EOF'
CONFIG_TARGET_mediatek=y
CONFIG_TARGET_mediatek_filogic=y
CONFIG_TARGET_mediatek_filogic_DEVICE_netis_nx31=y
# CONFIG_PACKAGE_trusted-firmware-a-mt7981-ram-ddr3 is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7981-ram-ddr4 is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7986-ram-ddr3 is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7986-ram-ddr4 is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7987-ram-comb is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7988-ram-comb is not set
# CONFIG_PACKAGE_trusted-firmware-a-mt7988-ram-ddr4 is not set
# CONFIG_FEED_podkop is not set
# CONFIG_FEED_podkopengine is not set
# CONFIG_FEED_amneziawg is not set
EOF
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    printf '# CONFIG_FEED_nxcontroller is not set\n' >> .config
else
    grep -E '^(# CONFIG_KERNEL_KALLSYMS is not set|CONFIG_KERNEL_KALLSYMS=y|CONFIG_KERNEL_BUILD_(USER|DOMAIN)=)' \
        "$official_build_config" >> .config
fi
declare -A luci_languages=()
for package in "${requested[@]}"; do
    printf 'CONFIG_PACKAGE_%s=y\n' "$package" >> .config
    if [[ "$package" =~ ^luci-i18n-.+-(pt-br|zh-cn|zh-tw|[[:alpha:]_]+)$ ]]; then
        language="${BASH_REMATCH[1]}"
        case "$language" in
            bn) language=bn_BD ;;
            no) language=nb_NO ;;
            pt-br) language=pt_BR ;;
            zh-cn) language=zh_Hans ;;
            zh-tw) language=zh_Hant ;;
        esac
        luci_languages["$language"]=1
    fi
done
# The language option enables the hidden translations for installed packages.
for language in "${!luci_languages[@]}"; do
    printf 'CONFIG_LUCI_LANG_%s=y\n' "$language" >> .config
done
for package in "${excluded[@]}"; do
    printf '# CONFIG_PACKAGE_%s is not set\n' "$package" >> .config
done

printf '\nResolving the NX31 source configuration...\n'
config_log="$SOURCE_DIR/.builder-defconfig.log"
if ! make defconfig 2>&1 | tee "$config_log"; then
    fail 'OpenWrt could not configure the NX31 source build.'
fi
if grep -Eiq '(^|:[[:space:]]*)error:|recursive dependency detected' "$config_log"; then
    fail 'Kconfig reported errors while resolving the NX31 source build.'
fi
grep -Fqx 'CONFIG_TARGET_mediatek=y' .config || fail 'mediatek target was not selected.'
grep -Fqx 'CONFIG_TARGET_mediatek_filogic=y' .config || fail 'filogic subtarget was not selected.'
grep -Fqx 'CONFIG_TARGET_mediatek_filogic_DEVICE_netis_nx31=y' .config || fail 'Netis NX31 profile was not selected.'
grep -Fqx 'CONFIG_PACKAGE_trusted-firmware-a-mt7981-spim-nand-ddr3=y' .config ||
    fail 'The required NX31 MT7981 SPI NAND boot firmware was not selected.'
if grep -Eq '^CONFIG_PACKAGE_trusted-firmware-a-mt798[1678]-ram-.*=[ym]$' .config; then
    fail 'Unneeded MediaTek RAM boot firmware was selected.'
fi
for package in "${requested[@]}"; do
    grep -Fqx "CONFIG_PACKAGE_$package=y" .config ||
        fail "Package is unavailable or incompatible with the NX31 source profile: $package"
done
for package in "${excluded[@]}"; do
    if grep -Fqx "CONFIG_PACKAGE_$package=y" .config; then
        fail "OpenWrt defconfig did not exclude: $package"
    fi
done
printf 'Verified mediatek/filogic, netis_nx31 and the selected packages.\n'
if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ]; then
    check_selected_kernel_options
fi

# This mode compiles AmneziaWG locally. Keep the release's official kmod
# repository and omit ImageBuilder's third-party binary AWG feed and key.
stage_netis_overlay "$OVERLAY" "$SOURCE_DIR/files" --delete --delete-excluded \
    --exclude=/etc/openwrt-builder/backup-OpenWrt.tar.gz \
    --exclude=/etc/openwrt-builder/netis-personal \
    --exclude=/etc/apk/repositories.d/customfeeds.list \
    --exclude=/etc/apk/keys/awg-openwrt-feed.pem \
    --exclude=/usr/lib/podkop/sing_box_config_manager.sh
if [ -n "$enrollment_profile" ]; then
    install -d -m 0700 "$SOURCE_DIR/files/etc/nx-enrollment"
    install -m 0600 "$enrollment_profile" "$SOURCE_DIR/files/etc/nx-enrollment/profile.json"
fi
if [ -n "$discovery_profile" ]; then
    install -d -m 0755 "$SOURCE_DIR/files/etc/nx-discovery"
    install -m 0644 "$discovery_profile" "$SOURCE_DIR/files/etc/nx-discovery/profile.json"
fi
if grep -Fqx 'CONFIG_PACKAGE_podkop=y' .config; then
    python3 "$ROOT/prepare-podkop-config.py" \
        "$LOCAL_FEEDS/podkop/podkop/files/usr/lib/sing_box_config_manager.sh" \
        "$SOURCE_DIR/files/usr/lib/podkop/sing_box_config_manager.sh"
fi
if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ]; then
    install -d "$SOURCE_DIR/files/etc/apk/repositories.d"
    printf '%s\n' "$official_kmods_repository" > "$SOURCE_DIR/files/etc/apk/repositories.d/openwrt-kmods.list"
fi
BACKUP_IN_IMAGE="$SOURCE_DIR/files/etc/openwrt-builder/backup-OpenWrt.tar.gz"
if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ] && [ -s "$BACKUP_ARCHIVE" ]; then
    mkdir -m 700 -p "$(dirname "$BACKUP_IN_IMAGE")"
    python3 "$ROOT/validate-backup.py" "$BACKUP_ARCHIVE" --sanitize-to "$BACKUP_IN_IMAGE"
    printf 'Optional backup archive will be embedded and restored on first boot.\n'
fi
