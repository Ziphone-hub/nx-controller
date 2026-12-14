#!/bin/sh
# Install the signed NX client bundle for this router's OpenWrt series.
set -eu
umask 077

usage() {
    echo 'NX Connect for OpenWrt'
    echo 'Usage: sh install-nx-connect.sh [--check] [bundle-directory | https://host/directory]'
    echo 'Use a matching archive next to this script, or download it from GitHub Releases.'
}
fail() { printf '%s\n' "$*" >&2; exit 1; }

check_only=0
case ${1:-} in
    --help|-h) usage; exit 0 ;;
    --check) check_only=1; shift ;;
esac
[ "$#" -le 1 ] || { usage >&2; exit 2; }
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
    24.10)
        manager=opkg
        archive=NX-BPI-Connect-24.10.8-IPK.tar.gz
        digest=677b57e1324132bac5732b0acb613ed5ec03dcc252e2113be99516cbcc685a8f
        ;;
    25.12)
        manager=apk
        archive=NX-BPI-Connect-25.12.6-APK.tar.gz
        digest=272354fb444100f33ff4321a40f8e37f1ea492fba4d1118976535dd3ad60e8f3
        ;;
    *) fail "Unsupported OpenWrt release: $release" ;;
esac
command -v "$manager" >/dev/null 2>&1 || fail "OpenWrt $release requires $manager."
if [ "$#" -eq 1 ]; then
    source_dir=$1
else
    source_dir=$(dirname "$0")
    if [ ! -f "$source_dir/$archive" ]; then
        source_dir=https://github.com/Ziphone-hub/nx-controller/releases/download/nx-connect-0.1.0-r1
    fi
fi

work=$(mktemp -d /tmp/nx-connect.XXXXXXXX)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
printf 'NX Connect | OpenWrt %s (%s) -> %s\n' "$release" "$manager" "$archive"
case $source_dir in
    https://?*)
        wget -O "$work/bundle.tar.gz" "${source_dir%/}/$archive" || fail "Could not download $archive."
        ;;
    *://*|-*|'') fail 'Use a local directory or an HTTPS directory URL.' ;;
    *)
        [ -f "$source_dir/$archive" ] || fail "Place $archive in $source_dir or specify its directory."
        cp "$source_dir/$archive" "$work/bundle.tar.gz"
        ;;
esac
cd "$work"
printf '%s  bundle.tar.gz\n' "$digest" | sha256sum -c - || fail "SHA-256 mismatch for $archive."
[ "$check_only" -eq 0 ] || exit 0
tar -xzf bundle.tar.gz
sh nx-bpi-connect/install.sh
