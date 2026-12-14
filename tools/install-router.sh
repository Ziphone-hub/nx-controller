#!/bin/sh
# Bootstrap for the operator's one-line command in a stock OpenWrt root shell.
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
hex256() {
    [ "${#1}" = 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}
[ "$#" = 4 ] || fail 'Use the private router command supplied by your BPI administrator.'
base=$1
ca_sha=$2
grant=$3
installer_sha=$4
hex256 "$ca_sha" && hex256 "$grant" && hex256 "$installer_sha" || fail 'Invalid installation parameters.'
case "$base" in https://?*) ;; *) fail 'Expected an HTTPS installation server.' ;; esac
authority=${base#https://}
case "$authority" in ''|*[!A-Za-z0-9.:-]*|:*|-*) fail 'Expected a server name or IPv4 address and optional port.' ;; esac
[ "$(id -u)" = 0 ] && [ -r /etc/openwrt_release ] || fail 'Run in the OpenWrt client console as root.'
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = mediatek/filogic ] && [ "${DISTRIB_ARCH:-}" = aarch64_cortex-a53 ] ||
    fail 'Expected an OpenWrt mediatek/filogic client with aarch64_cortex-a53 packages.'
[ ! -x /usr/sbin/nx-controller ] && [ ! -e /etc/config/nx_controller ] || fail 'Run on the client router.'
command -v uclient-fetch >/dev/null || fail 'OpenWrt uclient-fetch with TLS support is required.'

tmp=$(mktemp -d /tmp/nx-connect-install.XXXXXXXX) || exit 1
trap 'rm -rf "$tmp"' 0
trap 'exit 1' HUP INT TERM
check_file() { printf '%s  %s\n' "$1" "$2" | sha256sum -c - >/dev/null; }
# The stock router lacks this private CA. Only public bytes are requested until
# they match the fingerprint in the operator command. Cap the untrusted reply.
(ulimit -f 32; uclient-fetch -q -Y off -T 30 --no-check-certificate -O "$tmp/ca.pem" "$base/api/v1/installation/ca.pem") ||
    fail 'Could not download the installation CA from BPI.'
check_file "$ca_sha" "$tmp/ca.pem" || fail 'BPI installation CA fingerprint mismatch.'
(ulimit -f 131072; uclient-fetch -q -Y off -T 180 --ca-certificate="$tmp/ca.pem" \
    --header="Authorization: Bearer $grant" -O "$tmp/client.sh" "$base/api/v1/installation/client.sh") ||
    fail 'BPI refused the download or its TLS certificate could not be verified.'
unset grant
set --
check_file "$installer_sha" "$tmp/client.sh" || fail 'NX Connect installer checksum mismatch.'
sh "$tmp/client.sh"
