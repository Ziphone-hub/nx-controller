#!/usr/bin/env bash
# Run in an unpacked, dedicated OpenWrt Filogic SDK configured by make defconfig.
set -euo pipefail

if [[ $# != 5 ]]; then
    echo "Usage: $0 SDK_DIRECTORY OPENWRT_GO_RECIPE_DIR GO_BINARY PUBLIC_PROFILE OUTPUT_DIRECTORY" >&2
    exit 2
fi
project="$(cd "$(dirname "$0")/.." && pwd)"
sdk="$(realpath -e "$1")"
go_recipe="$(realpath -e "$2")"
go_bin="$(realpath -e "$3")"
profile="$(realpath -e "$4")"
out="$(realpath -m "$5")"
publish="$(mktemp -d)"
trap 'rm -rf -- "$publish"' EXIT
kit="$project/engine/netis-nx31-buildkit"
keys="${NX_PACKAGE_SIGNING_DIR:-$HOME/.local/share/nx-controller/package-signing}"
test -r "$sdk/.config"
grep -Fqx 'CONFIG_TARGET_mediatek_filogic=y' "$sdk/.config"
grep -Fqx 'CONFIG_TARGET_ARCH_PACKAGES="aarch64_cortex-a53"' "$sdk/.config"
[[ "$(basename "$sdk")" =~ ^openwrt-sdk-(24\.10|25\.12)\.[0-9]+-mediatek-filogic_ ]] ||
    { echo "Unexpected SDK target or version" >&2; exit 2; }
if [[ "${BASH_REMATCH[1]}" == 24.10 ]]; then format=ipk; else format=apk; fi
if [[ "$format" == apk ]]; then grep -Fqx 'CONFIG_USE_APK=y' "$sdk/.config"
else ! grep -Fqx 'CONFIG_USE_APK=y' "$sdk/.config"; fi
test -f "$go_recipe/golang-values.mk"
go_version="$("$go_bin" env GOVERSION)"
[[ "$go_version" =~ ^go(1\.[0-9]+)\.[0-9]+$ ]]
go_series="${BASH_REMATCH[1]}"
export PATH="$sdk/staging_dir/host/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export STAGING_DIR="$sdk/staging_dir/target-aarch64_cortex-a53_musl"
test -d "$STAGING_DIR"
mkdir -p "$sdk/feeds/packages/lang" "$sdk/staging_dir/hostpkg/lib" "$out"
if [[ ! -e "$sdk/feeds/packages/lang/golang" ]]; then ln -s "$go_recipe" "$sdk/feeds/packages/lang/golang"; fi
if [[ ! -e "$sdk/staging_dir/hostpkg/lib/go-$go_series" ]]; then
    ln -s "$(dirname "$(dirname "$go_bin")")" "$sdk/staging_dir/hostpkg/lib/go-$go_series"
fi
mkdir -p -m 700 "$keys"
[[ "$(stat -c '%u:%a' "$keys")" == "$(id -u):700" ]]
exec 8>"$keys/.key-generation.lock"
flock -x 8
if [[ "$format" == apk ]]; then
    if [[ ! -e "$keys/nx-local-apk.pem" ]]; then
        (umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$keys/nx-local-apk.pem")
    fi
    openssl pkey -in "$keys/nx-local-apk.pem" -pubout -out "$publish/nx-local-apk.pem"
else
    if [[ ! -e "$keys/nx-local-ipk" ]]; then
        (umask 077; usign -G -s "$keys/nx-local-ipk" -p "$keys/nx-packages.pub" -c 'NX personal Filogic packages')
    fi
    install -m 644 "$keys/nx-packages.pub" "$publish/nx-packages.pub"
fi
flock -u 8

compile_package() {
    local name="$1" source="$kit/package/$1" staged="$sdk/package/nx-standalone/$1"
    local version release path binary
    mkdir -p "$staged"
    install -m 644 "$source/Makefile" "$staged/Makefile"
    rsync -r --delete "$source/files/" "$staged/files/"
    case "$name" in
        nx-agent|nx-wireguard-openwrt)
            binary=nx-wireguard; [[ "$name" != nx-agent ]] || binary=nx-agent-register
            bash "$kit/stage-nx-agent-source.sh" "$project/nx-controller" "$staged/src" "$binary"
            ;;
        nx-bpi-connect)
            python3 "$kit/validate-enrollment-profile.py" --discovery --public-copy "$staged/files/profile.json" -- "$profile"
            ;;
    esac
    local flags=("TOPDIR=$sdk" "CONFIG_PACKAGE_${name}=m" "GO_HOST_VERSION=$go_series"
                 "BUILD_KEY_APK_SEC=$keys/nx-local-apk.pem" "BUILD_KEY_APK_PUB=$publish/nx-local-apk.pem")
    make -C "$staged" "${flags[@]}" clean
    make -C "$staged" -j2 "${flags[@]}" compile
    version="$(sed -n 's/^PKG_VERSION:=//p' "$staged/Makefile")"
    release="$(sed -n 's/^PKG_RELEASE:=//p' "$staged/Makefile")"
    if [[ "$format" == apk ]]; then
        path="$(find "$sdk/bin" -type f -name "$name-$version-r$release.apk")"
    else
        path="$(find "$sdk/bin" -type f -name "${name}_$version-r${release}_*.ipk")"
    fi
    test -f "$path"
    install -m 644 "$path" "$publish/"
}

for package in nx-agent nx-wireguard-openwrt nx-bpi-connect; do compile_package "$package"; done
payload="$publish/.payload"
mkdir "$payload"
if [[ "$format" == apk ]]; then
    for package in "$publish"/*.apk; do
        # The SDK produces an unsigned ADB. Only the private staging directory
        # contains the three files made above. Every install uses normal trust.
        apk adbsign --allow-untrusted --reset-signatures --sign-key "$keys/nx-local-apk.pem" "$package"
        apk --keys-dir "$publish" verify "$package"
        apk --keys-dir "$publish" extract --no-chown --destination "$payload" "$package"
    done
else
    (cd "$publish"; MKHASH="$sdk/staging_dir/host/bin/mkhash" "$sdk/scripts/ipkg-make-index.sh" . >Packages; gzip -n -c Packages >Packages.gz)
    usign -S -m "$publish/Packages" -s "$keys/nx-local-ipk" -x "$publish/Packages.sig"
    usign -V -m "$publish/Packages" -p "$publish/nx-packages.pub" -x "$publish/Packages.sig"
    for package in "$publish"/*.ipk; do
        tar -xzOf "$package" ./data.tar.gz | tar -xz --no-same-owner -C "$payload"
    done
fi
python3 - "$payload" <<'PY'
import struct
import sys
from pathlib import Path

for name in ("nx-agent-register", "nx-wireguard"):
    data = (Path(sys.argv[1]) / "usr/sbin" / name).read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != 183:
        raise SystemExit(f"{name} must be a little-endian AArch64 ELF64")
    entry, offset = struct.unpack_from("<QQ", data, 24)
    size, count = struct.unpack_from("<HH", data, 54)
    runnable = False
    for index in range(count):
        kind, flags, start, addr, _, filesz = struct.unpack_from("<IIQQQQ", data, offset + index * size)
        if kind == 3:
            raise SystemExit(f"{name} requires an external ELF interpreter")
        if kind == 1 and filesz > len(data) - start:
            raise SystemExit(f"{name} contains a truncated loadable segment")
        if kind == 1 and flags & 1 and addr <= entry < addr + filesz:
            runnable = True
    if not runnable:
        raise SystemExit(f"{name} has no executable entry point")
PY
cmp "$kit/package/nx-agent/files/usr/sbin/nx-agent" "$payload/usr/sbin/nx-agent"
cmp "$kit/package/nx-bpi-connect/files/nx-bpi-connect-control" "$payload/usr/libexec/nx-bpi-connect-control"
cmp "$sdk/package/nx-standalone/nx-bpi-connect/files/profile.json" "$payload/usr/share/nx-bpi-connect/profile.json"
sha256sum "$payload/usr/share/nx-bpi-connect/profile.json" | cut -d' ' -f1 > "$publish/profile.sha256"
install -m 644 "$publish"/* "$out/"
