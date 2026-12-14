#!/bin/sh
# Install the signed client and its release-matched dependency repository.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$#" -eq 0 ] || fail 'Usage: sh install.sh'
[ "$(id -u)" = 0 ] || fail 'Run as the local router administrator.'
cd "$(dirname "$0")"
bundle=$(pwd -P)
[ -r /etc/openwrt_release ] || fail 'OpenWrt release information is missing.'
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = mediatek/filogic ] && [ "${DISTRIB_ARCH:-}" = aarch64_cortex-a53 ] ||
    fail 'This bundle requires OpenWrt mediatek/filogic (aarch64_cortex-a53).'
[ ! -x /usr/sbin/nx-controller ] && [ ! -e /etc/config/nx_controller ] || fail 'This router already runs the BPI controller.'
for profile in /etc/nx-discovery/profile.json /etc/nx-enrollment/profile.json; do
    [ ! -e "$profile" ] || fail 'This router already has an NX firmware profile or a device invitation.'
done
if [ ! -f /etc/nx-agent/standalone.sha256 ]; then
    for existing in /etc/nx-agent/registration.state /etc/nx-agent/registration.poll /etc/nx-agent/registration.token /etc/nx-wireguard/plan.json; do
        [ ! -e "$existing" ] || fail 'An existing NX installation was found. Check its enrollment before installing.'
    done
    for setting in nx_agent.main.enabled nx_wireguard.main.enabled nx_wireguard.main.jobs_enabled; do
        case "$(uci -q get "$setting" || :)" in ''|0) ;; *) fail 'NX is already enabled on this router.' ;; esac
    done
    [ -z "$(uci -q get nx_agent.main.controller_url || :)" ] || fail 'An NX controller is already configured.'
    if ip link show dev nxsvc >/dev/null 2>&1; then
        fail 'An existing tunnel already uses the nxsvc interface.'
    fi
fi
release=${DISTRIB_RELEASE:-unknown}
case "${release##*.}" in ''|*[!0-9]*) fail "Unsupported OpenWrt release: $release" ;; esac
case "${release%.*}" in
    25.12) format=apk ;;
    24.10) format=ipk ;;
    *) fail "OpenWrt $release: use packages built for this OpenWrt series." ;;
esac
[ -f "./$format.release" ] || fail "Extract the $format bundle for this router."
sha256sum -c SHA256SUMS || fail 'The release files do not match SHA256SUMS.'
if [ -f profile.sha256 ]; then
    expected_profile=$(cat profile.sha256)
    case "$expected_profile" in *[!0-9a-f]*|'') fail 'Invalid NX profile checksum.' ;; esac
    [ "${#expected_profile}" -eq 64 ] || fail 'Invalid NX profile checksum.'
    installed_profile=/usr/share/nx-bpi-connect/profile.json
    if [ -e "$installed_profile" ]; then
        previous=$(sha256sum "$installed_profile")
        [ "${previous%% *}" = "$expected_profile" ] || fail 'На роутере уже установлен другой профиль BPI. Проверьте контроллер выбранного комплекта.'
    fi
    if [ -e /etc/nx-agent/standalone.sha256 ]; then
        [ "$(cat /etc/nx-agent/standalone.sha256)" = "$expected_profile" ] || fail 'Устройство уже привязано к другому профилю BPI.'
    fi
fi

tmp=$(mktemp -d /tmp/nx-connect-install.XXXXXXXX) || exit 1
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
if [ -d packages ]; then
    [ "$(cat "$format.release")" = "$release" ] || fail "This bundle requires OpenWrt $(cat "$format.release")."
    expected_kernel=$(cat packages/kernel.version)
    case "$expected_kernel" in ''|*[!0-9a-zA-Z.~_+-]*) fail 'Invalid kernel ABI in the bundle.' ;; esac
    if [ "$format" = apk ]; then
        apk info --installed "kernel=$expected_kernel" >/dev/null || fail "Kernel ABI mismatch: expected $expected_kernel."
        mkdir "$tmp/keys"
        cp -RL /etc/apk/keys/. "$tmp/keys/"
        if [ -e "$tmp/keys/nx-local-apk.pem" ]; then
            cmp -s nx-local-apk.pem "$tmp/keys/nx-local-apk.pem" || fail 'APK public key filename conflict.'
        else
            cp nx-local-apk.pem "$tmp/keys/"
        fi
        ln -s "$bundle/packages" "$tmp/repo"
        for idx in "$tmp"/repo/*/packages.adb; do
            [ -f "$idx" ] || fail 'Offline APK index is missing.'
            printf '%s\n' "$idx"
        done >"$tmp/repositories"
        apk --no-network --keys-dir "$tmp/keys" --repositories-file "$tmp/repositories" add nx-bpi-connect
    else
        current=$(opkg status kernel | sed -n 's/^Version: //p')
        [ "$current" = "$expected_kernel" ] || fail "Kernel ABI mismatch: expected $expected_kernel, found $current."
        usign -V -p nx-packages.pub -x packages/Packages.sig -m packages/Packages
        mkdir "$tmp/lists"
        ln -s "$bundle/packages" "$tmp/repo"
        cp packages/Packages "$tmp/lists/nx_offline"
        {
            printf 'dest root /\ndest ram /tmp\narch all 1\narch noarch 1\narch %s 10\n' "$DISTRIB_ARCH"
            printf 'option overlay_root /overlay\nsrc nx_offline file://%s/repo\n' "$tmp"
        } >"$tmp/opkg.conf"
        opkg -f "$tmp/opkg.conf" -l "$tmp/lists" install nx-bpi-connect
    fi
    printf '%s\n' 'Open NX Controller on the BPI, match the WAN MAC and approve the device request.'
    nx-bpi-connect status
    exit 0
fi
if [ "$format" = apk ]; then
    command -v apk >/dev/null || fail 'apk was not found.'
    mkdir "$tmp/keys"
    cp -RL /etc/apk/keys/. "$tmp/keys/"
    set -- ./*.pem
    [ "$#" -eq 1 ] && [ -f "$1" ] || fail 'Expected one APK release public key.'
    keyname=${1##*/}
    if [ -e "$tmp/keys/$keyname" ]; then
        cmp -s "$1" "$tmp/keys/$keyname" || fail 'APK public key filename conflict.'
    else
        cp "$1" "$tmp/keys/$keyname"
    fi
    set -- "$bundle"/nx-agent-*.apk "$bundle"/nx-wireguard-openwrt-*.apk "$bundle"/nx-bpi-connect-*.apk
    [ "$#" -eq 3 ] || fail 'Expected exactly one package per component.'
    for package do [ -f "$package" ] || fail "Missing package: $package"; done
    apk --keys-dir "$tmp/keys" verify "$@"
    apk --keys-dir "$tmp/keys" add "$@"
else
    command -v opkg >/dev/null || fail 'opkg was not found.'
    set -- ./*.pub
    [ "$#" -eq 1 ] && [ -f "$1" ] || fail 'Expected one usign release public key.'
    gzip -dc Packages.gz > "$tmp/Packages"
    usign -V -p "$1" -x Packages.sig -m "$tmp/Packages"
    set -- "$bundle"/nx-agent_*.ipk "$bundle"/nx-wireguard-openwrt_*.ipk "$bundle"/nx-bpi-connect_*.ipk
    [ "$#" -eq 3 ] || fail 'Expected exactly one package per component.'
    for package do
        [ -f "$package" ] || fail "Missing package: $package"
        name=${package##*/}
        digest=$(awk -v name="$name" '
            /^Filename: / {file=$2; sub(/^\.\//, "", file)}
            /^SHA256sum: / {hash=$2}
            /^$/ {if (file==name) print hash; file=""; hash=""}
            END {if (file==name) print hash}' "$tmp/Packages")
        actual=$(sha256sum "$package")
        [ "$digest" = "${actual%% *}" ] || fail "Package differs from signed index: $name"
    done
    opkg update
    opkg install "$@"
fi
printf '%s\n' 'Open NX Controller on the BPI, match the WAN MAC and approve the device request.'
nx-bpi-connect status
