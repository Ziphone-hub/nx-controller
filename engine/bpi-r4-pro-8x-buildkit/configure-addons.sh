# Sourced after prepare-board.sh has prepared the vendor tree and .config.

bpi_fetch_addon() {
    local repository="$1" commit="$2" destination="$3"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid addon source commit for $repository."
    if [ ! -e "$destination" ]; then
        git init -q "$destination"
    fi
    [ -d "$destination/.git" ] || fail "Incomplete addon checkout: $destination"
    if [ "$(git -C "$destination" rev-parse --verify HEAD 2>/dev/null || true)" != "$commit" ]; then
        git -C "$destination" fetch --depth 1 "$repository" "$commit"
        git -C "$destination" checkout --quiet --detach "$commit"
    fi
    git -C "$destination" diff --quiet "$commit" -- ||
        fail "Local changes in resolved addon checkout: $destination"
    printf 'Using %s commit %s\n' "$repository" "$commit"
}

bpi_prepare_engine() {
    local package_dir="$1" source="$2"
    local engine_version engine_line engine_release engine_key release_info
    local sb_version sb_hash sb_release target_arch linker linker_version
    [[ "$ENGINE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$ ]] ||
        fail "Invalid Podkop engine tag: $ENGINE_TAG"
    mkdir -p "$package_dir"
    rsync -a --delete "$source/openwrt/podkop-engine/" "$package_dir/"
    engine_version="${ENGINE_TAG#v}"
    engine_version="${engine_version%-r*}"
    engine_line="${engine_version%.*}"
    engine_release="${ENGINE_TAG##*-r}"
    engine_key="${engine_line//./_}"
    release_info="$(
        source "$source/versions.env"
        version_key="SB_${engine_key}_VERSION"
        hash_key="SB_${engine_key}_HASH"
        release_key="SB_${engine_key}_RELEASE"
        printf '%s %s %s %s %s\n' \
            "${!version_key:-}" "${!hash_key:-}" "${!release_key:-}" \
            "$GOLANG_FEED_REPO" "$GOLANG_FEED_COMMIT"
    )"
    read -r sb_version sb_hash sb_release BPI_GO_REPO BPI_GO_COMMIT <<< "$release_info"
    [ "$sb_version" = "$engine_version" ] && [ "$sb_release" = "$engine_release" ] ||
        fail "Podkop engine source metadata does not match $ENGINE_TAG."
    [[ "$sb_hash" =~ ^[0-9a-f]{64}$ && "$BPI_GO_COMMIT" =~ ^[0-9a-f]{40}$ ]] ||
        fail 'Invalid Podkop Engine source hash or Go recipe commit.'
    [ "$BPI_GO_REPO" = 'https://github.com/openwrt/packages.git' ] ||
        fail "Unexpected Go recipe repository: $BPI_GO_REPO"
    mkdir -p "$package_dir/patches"
    cp "$source/patches/v$engine_line/"*.patch "$package_dir/patches/"
    printf 'SB_VERSION:=%s\nSB_HASH:=%s\nSB_RELEASE:=%s\n' \
        "$sb_version" "$sb_hash" "$sb_release" > "$package_dir/version.mk"

    target_arch="$(sed -nE 's/^CONFIG_TARGET_ARCH_PACKAGES="([A-Za-z0-9_.-]+)"$/\1/p' .config)"
    [ -n "$target_arch" ] || fail 'The BPI package architecture is missing from .config.'
    if [ "$ENGINE_PACKAGE_NAME" = podkop-engine-full ] &&
        grep -Fwq "$target_arch" "$package_dir/naive.pkgarchs"; then
        linker="${PODKOP_ENGINE_LLD:-/usr/lib/llvm-19/bin/ld.lld}"
        [ -x "$linker" ] ||
            fail 'Podkop Engine Full with NaiveProxy requires LLVM lld 19 or newer.'
        linker_version="$("$linker" --version)"
        [[ "$linker_version" =~ LLD[[:space:]]+([0-9]+) && "${BASH_REMATCH[1]}" -ge 19 ]] ||
            fail "NaiveProxy requires LLVM lld 19 or newer. Found: $linker_version"
        export PODKOP_ENGINE_LLD="$linker"
        if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
            [ "$target_arch" = aarch64_cortex-a53 ] ||
                fail "The Cronet source build does not support $target_arch."
            python3 "$COMMON/prepare-cronet-source.py" \
                "$package_dir" "$sb_version" "$sb_hash" \
                "$HOME/OpenWrt-Builder-source/nx-controller-cronet" "$OUT" ||
                fail 'Could not prepare source-built Cronet for Podkop Engine Full.'
            [ -s "$OUT/cronet-source.json" ] ||
                fail 'Cronet source build evidence is missing.'
        fi
    elif [ "$ENGINE_PACKAGE_NAME" = podkop-engine-full ]; then
        if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
            fail "Podkop Engine Full does not support NaiveProxy on $target_arch."
        fi
        printf 'The Podkop Engine release does not provide NaiveProxy for %s.\n' "$target_arch"
    fi
}

bpi_go_recipe_version() {
    local reference="${1:-}" values series recipe patch
    if [ -n "$reference" ]; then
        values="$(git -C feeds/packages show "$reference:lang/golang/golang-values.mk")" || return 1
    else
        values="$(cat feeds/packages/lang/golang/golang-values.mk)" || return 1
    fi
    series="$(sed -nE 's/^GO_DEFAULT_VERSION[[:space:]]*:?=[[:space:]]*([0-9]+\.[0-9]+)[[:space:]]*$/\1/p' <<< "$values")"
    [[ "$series" =~ ^[0-9]+\.[0-9]+$ ]] || return 1
    if [ -n "$reference" ]; then
        recipe="$(git -C feeds/packages show "$reference:lang/golang/golang$series/Makefile")" || return 1
    else
        recipe="$(cat "feeds/packages/lang/golang/golang$series/Makefile")" || return 1
    fi
    patch="$(sed -nE 's/^GO_VERSION_PATCH[[:space:]]*:?=[[:space:]]*([0-9]+)[[:space:]]*$/\1/p' <<< "$recipe")"
    [[ "$patch" =~ ^[0-9]+$ ]] || return 1
    printf '%s.%s\n' "$series" "$patch"
}

bpi_prepare_go() {
    local tested vendor
    if ! git -C feeds/packages cat-file -e "$BPI_GO_COMMIT:lang/golang/golang-package.mk" 2>/dev/null; then
        git -C feeds/packages fetch --depth 1 "$BPI_GO_REPO" "$BPI_GO_COMMIT"
    fi
    tested="$(bpi_go_recipe_version "$BPI_GO_COMMIT")" ||
        fail "Unable to read Go compatibility requirements for Podkop Engine $ENGINE_TAG."
    vendor="$(bpi_go_recipe_version)" || fail 'Unable to read the vendor Go recipe version.'
    if [ "$(printf '%s\n' "$tested" "$vendor" | sort -V | head -n 1)" = "$vendor" ] &&
        [ "$tested" != "$vendor" ]; then
        printf 'Updating the Go recipe from %s to the Podkop Engine pin %s (%s).\n' \
            "$vendor" "$tested" "$BPI_GO_COMMIT"
        git -C feeds/packages restore --source="$BPI_GO_COMMIT" --worktree -- lang/golang
        ./scripts/feeds update -i packages
        ./scripts/feeds install -p packages golang
    else
        printf 'Using vendor Go %s for Podkop Engine tested with Go %s.\n' "$vendor" "$tested"
    fi
}

SELECTION="$(python3 "$COMMON/check-package-list.py" --selectors "$PACKAGE_FILE")"
release_values="$(python3 "$COMMON/resolve-build-releases.py" --mode source \
    --version "$VERSION" --packages "$PACKAGE_FILE")"
# The shared resolver emits only fixed shell-quoted assignment names.
eval "$release_values"

cd "$SOURCE_DIR"
[ -s .config ] && [ -s feeds.conf ] || fail 'Vendor board preparation did not produce the configuration and feed list.'
local_feeds="$BPI_WORK/stage47-feeds"
addon_sources="$BPI_WORK/addon-sources"
mkdir -p "$local_feeds" "$addon_sources"

# The vendor feed list also contains its board-specific recipes and exact pins.
sed -i -E '/^src-link[[:space:]]+(podkop|podkopengine|amneziawg|nxcontroller)[[:space:]]+/d' feeds.conf
addon_feeds=()
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    wireguard_package="$local_feeds/nxcontroller/nx-wireguard-openwrt"
    [ -s "$COMMON/nx-wireguard-openwrt/Makefile" ] || fail 'The NX service WireGuard recipe is missing.'
    mkdir -p "$wireguard_package"
    rsync -a --delete "$COMMON/nx-wireguard-openwrt/" "$wireguard_package/"
    bash "$COMMON/stage-nx-agent-source.sh" "${NX_AGENT_SOURCE_DIR:-$ROOT/../../nx-controller}" \
        "$wireguard_package/src" nx-wireguard || fail 'Cannot stage the service WireGuard sources.'
    controller_package="$local_feeds/nxcontroller/nx-controller"
    [ -s "$ROOT/package/nx-controller/Makefile" ] || fail 'The NX Controller recipe is missing.'
    mkdir -p "$controller_package"
    rsync -a --delete "$ROOT/package/nx-controller/" "$controller_package/"
    bash "$COMMON/stage-nx-agent-source.sh" "${NX_AGENT_SOURCE_DIR:-$ROOT/../../nx-controller}" \
        "$controller_package/src" nx-controller || fail 'Cannot stage the NX Controller sources.'
    backup_package="$local_feeds/nxcontroller/nx-backup"
    [ -s "$ROOT/package/nx-backup/Makefile" ] || fail 'The NX backup recipe is missing.'
    mkdir -p "$backup_package"
    rsync -a --delete "$ROOT/package/nx-backup/" "$backup_package/"
    luci_controller_package="$local_feeds/nxcontroller/luci-app-nx-controller"
    [ -s "$ROOT/package/luci-app-nx-controller/Makefile" ] || fail 'The NX Controller LuCI recipe is missing.'
    mkdir -p "$luci_controller_package"
    rsync -a --delete "$ROOT/package/luci-app-nx-controller/" "$luci_controller_package/"
    printf 'src-link nxcontroller %s/nxcontroller\n' "$local_feeds" >> feeds.conf
    addon_feeds+=(nxcontroller)
fi
if [ -n "${PODKOP_TAG:-}" ]; then
    podkop_source="$addon_sources/podkop-$PODKOP_COMMIT"
    bpi_fetch_addon https://github.com/itdoginfo/podkop.git "$PODKOP_COMMIT" "$podkop_source"
    mkdir -p "$local_feeds/podkop/"{podkop,luci-app-podkop}
    rsync -a --delete "$podkop_source/podkop/" "$local_feeds/podkop/podkop/"
    rsync -a --delete "$podkop_source/luci-app-podkop/" "$local_feeds/podkop/luci-app-podkop/"
    python3 "$COMMON/prepare-source-packages.py" "$local_feeds/podkop" "$ENGINE_PACKAGE_NAME"
    export PODKOP_VERSION="${PODKOP_TAG#v}"
    printf 'src-link podkop %s/podkop\n' "$local_feeds" >> feeds.conf
    addon_feeds+=(podkop)
fi
if [ -n "${AWG_COMMIT:-}" ]; then
    awg_source="$addon_sources/awg-openwrt-$AWG_COMMIT"
    bpi_fetch_addon https://github.com/2Grey/awg-openwrt.git "$AWG_COMMIT" "$awg_source"
    printf 'src-link amneziawg %s\n' "$awg_source" >> feeds.conf
    addon_feeds+=(amneziawg)
fi
if [ -n "${ENGINE_TAG:-}" ]; then
    engine_source="$addon_sources/podkop-engine-$ENGINE_COMMIT"
    bpi_fetch_addon https://github.com/podkop-net/podkop-engine.git "$ENGINE_COMMIT" "$engine_source"
    bpi_prepare_engine "$local_feeds/podkopengine/podkop-engine" "$engine_source"
    printf 'src-link podkopengine %s/podkopengine\n' "$local_feeds" >> feeds.conf
    addon_feeds+=(podkopengine)
fi
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] || [ -n "${ENGINE_TAG:-}" ]; then
    bpi_prepare_go
fi
for addon_feed in "${addon_feeds[@]}"; do
    ./scripts/feeds update "$addon_feed"
    ./scripts/feeds install -a -p "$addon_feed"
done

# Preserve the board and installer configuration while applying the lean package preset.
python3 - "$COMMON" "$PACKAGE_FILE" "$ROOT/packages-vendor-optional.txt" \
    "${ENGINE_PACKAGE_NAME:-}" "$BPI_VENDOR_DIR/config/common.config" \
    "$BPI_VENDOR_DIR/config/$BPI_VENDOR_BOARD.config" "$BPI_LAN_IP" "$BPI_SLOT_MIB" <<'PY'
from ipaddress import IPv4Interface
from pathlib import Path
import re
import sys

shared, selection_path, optional_path, engine, common_config, board_config, lan_ip, slot_mib = sys.argv[1:]
sys.path.insert(0, shared)
from importlib import import_module

selector_module = import_module("check-package-list")
selectors = selector_module.read_selectors(Path(selection_path))
if "bpirouter-ui" in selectors:
    raise SystemExit("ERROR: BPI source mode does not include the proprietary bpirouter-ui APK.")

if engine and engine not in selectors:
    selectors.append(engine)

options = {"CONFIG_PACKAGE_" + package: False
           for package in selector_module.read_selectors(Path(optional_path))}
# These feeds provide source recipes only. Their APKs are compiled locally.
for feed in ("bpirouter", "podkop", "podkopengine", "amneziawg", "nxcontroller"):
    options["CONFIG_FEED_" + feed] = False
language_names = {"bn": "bn_BD", "no": "nb_NO", "pt-br": "pt_BR", "zh-cn": "zh_Hans", "zh-tw": "zh_Hant"}
for selector in selectors:
    package = selector.removeprefix("-")
    enabled = not selector.startswith("-")
    options["CONFIG_PACKAGE_" + package] = enabled
    match = re.fullmatch(r"luci-i18n-.+-(pt-br|zh-cn|zh-tw|[A-Za-z_]+)", package)
    if enabled and match:
        name = match[1]
        options["CONFIG_LUCI_LANG_" + language_names.get(name, name)] = True
options["CONFIG_PACKAGE_bpirouter-ui"] = False
options.update(CONFIG_IMAGEOPT=True, CONFIG_PREINITOPT=True, CONFIG_TARGET_DEFAULT_LAN_IP_FROM_PREINIT=True)
lan = IPv4Interface(f"{lan_ip}/24")
values = {
    "CONFIG_TARGET_PREINIT_IP": f'"{lan.ip}"',
    "CONFIG_TARGET_PREINIT_NETMASK": f'"{lan.netmask}"',
    "CONFIG_TARGET_PREINIT_BROADCAST": f'"{lan.network.broadcast_address}"',
    "CONFIG_TARGET_ROOTFS_PARTSIZE": str(int(slot_mib)),
}

config = Path(".config")
entry = re.compile(r"(?:# )?(CONFIG_[A-Za-z0-9_+.-]+)(?:=.+| is not set)")
lines = []
# Start with the vendor seeds before defconfig expands implicit dependencies.
for vendor_config in (common_config, board_config):
    for line in Path(vendor_config).read_text(encoding="utf-8").splitlines():
        match = entry.fullmatch(line)
        if not match or (match[1] not in options and match[1] not in values):
            lines.append(line)
for symbol, enabled in options.items():
    lines.append(f"{symbol}=y" if enabled else f"# {symbol} is not set")
lines.extend(f"{symbol}={value}" for symbol, value in values.items())
config.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY

printf '\nResolving the BPI-R4 Pro 8X source configuration...\n'
config_log="$BPI_WORK/stage47-defconfig.log"
if ! make defconfig 2>&1 | tee "$config_log"; then
    fail 'OpenWrt could not configure the BPI-R4 Pro 8X source build.'
fi
# Validate the selected board and packages in the resolved configuration.
# Unselected upstream feed recipes can emit Kconfig diagnostics.
grep -Fqx 'CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4-pro-8x=y' .config ||
    fail 'BPI-R4 Pro 8X board configuration changed unexpectedly.'
grep -Fxq "CONFIG_TARGET_ROOTFS_PARTSIZE=$BPI_SLOT_MIB" .config &&
    grep -Fxq 'CONFIG_TARGET_DEFAULT_LAN_IP_FROM_PREINIT=y' .config &&
    grep -Fxq "CONFIG_TARGET_PREINIT_IP=\"$BPI_LAN_IP\"" .config ||
    fail 'The requested BPI partition size or LAN address was not applied.'
if grep -Fqx 'CONFIG_PACKAGE_bpirouter-ui=y' .config; then
    fail 'The proprietary BpiRouter UI must not be present in a source image.'
fi
while IFS= read -r package; do
    [ -n "$package" ] || continue
    if [[ "$package" == -* ]]; then
        if grep -Fqx "CONFIG_PACKAGE_${package#-}=y" .config; then
            fail "BPI device defaults or other packages require excluded package: ${package#-}"
        fi
    else
        grep -Fqx "CONFIG_PACKAGE_$package=y" .config ||
            fail "Package is unavailable or incompatible with the BPI source profile: $package"
    fi
done <<< "$SELECTION"
if [ -n "${ENGINE_PACKAGE_NAME:-}" ]; then
    grep -Fqx "CONFIG_PACKAGE_$ENGINE_PACKAGE_NAME=y" .config ||
        fail "Resolved Podkop Engine is absent from the source configuration: $ENGINE_PACKAGE_NAME"
fi
