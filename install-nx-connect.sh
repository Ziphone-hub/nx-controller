#!/bin/sh
# Install the owner's locally built client bundle for this exact OpenWrt release.
set -eu
umask 077

usage() {
    echo 'NX Connect for OpenWrt'
    echo 'Usage: sh install-nx-connect.sh [--check] [directory | https://host/directory] [SHA256]'
    echo 'Local builds include a .sha256 file. For HTTPS, pass the SHA256 from the builder.'
}
fail() { printf '%s\n' "$*" >&2; exit 1; }

check_only=0
case ${1:-} in
    --help|-h) usage; exit 0 ;;
    --check) check_only=1; shift ;;
esac
[ "$#" -le 2 ] || { usage >&2; exit 2; }
[ "$(id -u)" = 0 ] || fail 'Run as root on the OpenWrt client router.'
[ -r /etc/openwrt_release ] || fail 'OpenWrt release information is missing.'
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = mediatek/filogic ] && [ "${DISTRIB_ARCH:-}" = aarch64_cortex-a53 ] ||
    fail 'Expected OpenWrt mediatek/filogic (aarch64_cortex-a53).'
[ ! -x /usr/sbin/nx-controller ] && [ ! -e /etc/config/nx_controller ] ||
    fail 'Run this installer on the client router. The NX Controller is installed here.'

release=${DISTRIB_RELEASE:-unknown}
case ${release##*.} in ''|*[!0-9]*) fail "Unsupported OpenWrt release: $release" ;; esac
case ${release%.*} in
    24.10) manager=opkg; format=IPK ;;
    25.12) manager=apk; format=APK ;;
    *) fail "Unsupported OpenWrt release: $release" ;;
esac
command -v "$manager" >/dev/null 2>&1 || fail "OpenWrt $release requires $manager."
archive="NX-BPI-Connect-$release-$format.tar.gz"
source_dir=${1:-$(dirname "$0")}
digest=${2:-}
case $source_dir in
    https://?*) [ -n "$digest" ] || fail 'Pass the SHA256 from your builder for an HTTPS installation.' ;;
    *://*|-*) fail 'Use a local directory or an HTTPS directory URL.' ;;
    *)
        [ -f "$source_dir/$archive" ] || fail "Build $archive for this router and place it in $source_dir."
        if [ -z "$digest" ]; then
            sums="$source_dir/$archive.sha256"
            [ -f "$sums" ] || sums="$source_dir/SHA256SUMS.txt"
            [ -f "$sums" ] || fail 'Copy the checksum file from your builder or pass its SHA256.'
            digest=$(awk -v name="$archive" '$2 == name || $2 == "*" name {print $1}' "$sums")
        fi
        ;;
esac
case $digest in ''|*[!0-9a-fA-F]*) fail 'Expected a single SHA256 from your builder.' ;; esac
[ "${#digest}" -eq 64 ] || fail 'Expected a 64-digit SHA256 from your builder.'

work=$(mktemp -d /tmp/nx-connect.XXXXXXXX)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
printf 'NX Connect | OpenWrt %s (%s) -> %s\n' "$release" "$manager" "$archive"
case $source_dir in
    https://?*)
        wget -q -O "$work/bundle.tar.gz" "${source_dir%/}/$archive" || fail "Could not download $archive."
        ;;
    *)
        cp "$source_dir/$archive" "$work/bundle.tar.gz"
        ;;
esac
cd "$work"
printf '%s  bundle.tar.gz\n' "$digest" | sha256sum -c - || fail "SHA-256 mismatch for $archive."
[ "$check_only" -eq 0 ] || exit 0
tar -xzf bundle.tar.gz
sh nx-bpi-connect/install.sh
