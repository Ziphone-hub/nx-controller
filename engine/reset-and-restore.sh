#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$#" -eq 2 ] || fail 'Usage: sh reset-and-restore.sh --check|--upgrade /tmp/image.itb'
action="$1"
case "$action" in --check|--upgrade) ;; *) fail 'Use --check or --upgrade.' ;; esac
[ "$(id -u)" -eq 0 ] || fail 'Run as root on the router.'
image="$(readlink -f -- "$2")" || fail 'Cannot resolve the image path.'
[ -f "$image" ] && [ -s "$image" ] || fail 'The firmware image is missing.'
board="$(ubus call system board | jsonfilter -e '@.board_name')"
case "$board" in
    netis,nx31|bananapi,bpi-r4-pro-8x) ;;
    *) fail 'This script supports Netis NX31 and BPI-R4 Pro 8X.' ;;
esac
sysupgrade -T "$image" || fail 'The firmware image is incompatible with this router.'

work="$(mktemp -d /tmp/nx-reset.XXXXXX)" || fail 'Cannot stage the recovery archive.'
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
stage="$work/files"
manifest="$work/paths"
archive="$work/restore.tar.gz"
mkdir -m 700 -- "$stage" "$work/delta"
touch "$manifest"

keep_file() {
    local name="$1" source="$2"
    [ -e "$source" ] || [ -L "$source" ] || return 0
    [ -f "$source" ] && [ ! -L "$source" ] &&
        [ "$(stat -c '%u' -- "$source")" = 0 ] &&
        [ "$(readlink -f -- "$source")" = "$source" ] ||
        fail "Cannot safely retain $name."
    mkdir -p -- "$stage/${name%/*}"
    cp -p -- "$source" "$stage/$name"
    printf '%s\n' "$name" >>"$manifest"
}

for name in \
    etc/shadow etc/config/dropbear etc/config/uhttpd \
    etc/config/network etc/config/dhcp etc/config/firewall etc/config/system \
    etc/dropbear/dropbear_rsa_host_key etc/dropbear/dropbear_ecdsa_host_key \
    etc/dropbear/dropbear_ed25519_host_key etc/uhttpd.crt etc/uhttpd.key \
    etc/nx-luci-tls/luci.pem etc/nx-luci-tls/luci.key \
    etc/nx-wireguard/plan.json.job.json etc/nx-wireguard/jobs-ca.pem \
    etc/nx-wireguard/standby-endpoint etc/nx-wireguard/primary-proof
do
    keep_file "$name" "/$name"
done

# AmneziaWG peers and private options can live inside UCI's network file.
# Edit only the staged copy. The general Podkop and AWG configs are outside the allowlist.
if [ -f "$stage/etc/config/network" ]; then
    network_package="nx_reset_${work##*.}"
    mkdir -m 700 "$work/uci"
    cp -p "$stage/etc/config/network" "$work/uci/$network_package"
    recovery_uci() { uci -q -c "$work/uci" -t "$work/delta" "$@"; }
    recovery_uci -X show "$network_package" >"$work/network"
    sed -n "s/^$network_package\.\([^.=]*\)=\([a-zA-Z0-9_]*\)$/\1 \2/p" "$work/network" >"$work/sections"
    while read -r section type; do
        protocol=
        if [ "$type" = interface ]; then
            protocol="$(recovery_uci get "$network_package.$section.proto" || :)"
        fi
        case "$type:$protocol" in
            amneziawg*:*|*:amneziawg*) recovery_uci delete "$network_package.$section" ;;
        esac
    done <"$work/sections"
    recovery_uci commit "$network_package"
    cp -p "$work/uci/$network_package" "$stage/etc/config/network"
fi

if [ "$board" = netis,nx31 ]; then
    if [ "$(uci -q get nx_agent.main.enabled || :)" = 1 ] && [ ! -s /etc/nx-agent/wireguard.key ]; then
        fail 'NX-Agent is enabled but its private identity is missing. Restore an existing backup first.'
    fi
    for name in \
        etc/config/wireless etc/config/nx_agent etc/config/nx_wireguard \
        etc/nx-agent/wireguard.key etc/nx-agent/registration.token \
        etc/nx-agent/registration.poll etc/nx-agent/registration.state \
        etc/nx-agent/registration-ca.pem etc/nx-agent/discovery.sha256 \
        etc/nx-agent/enrollment.sha256 etc/nx-wireguard/plan.json
    do
        keep_file "$name" "/$name"
    done
else
    for name in \
        etc/nx-controller/installation-initialized etc/nx-controller/installation/ca.pem \
        etc/nx-controller/installation/client.sh etc/nx-controller/installation/token.sha256 \
        etc/config/fstab etc/nx-controller/backup.key \
        etc/nx-controller/netis-ssh-host-keys.json etc/nx-controller/netis-luci-ca.pem \
        etc/nx-controller/standby-only etc/nftables.d/42-nx-phone-luci.nft
    do
        keep_file "$name" "/$name"
    done
    nx_source=
    database=/etc/nx-controller/nx.db
    configured_database="$(uci -q get nx_controller.main.database || :)"
    [ -z "$configured_database" ] || [ "$configured_database" = "$database" ] ||
        fail 'The controller uses a non-standard database path. Export it with the NX backup tool before upgrading.'
    if [ -e "$database" ] || [ -L "$database" ]; then
        [ -f "$database" ] && [ ! -L "$database" ] || fail 'The controller database is not a regular file.'
        # Capture a consistent database including committed changes in the WAL.
        nx-controller backup-key -output "$work/snapshot.key" >/dev/null
        nx-controller backup -root / -output "$work/snapshot.nxb" -key-file "$work/snapshot.key" >/dev/null
        metadata="$(nx-controller backup-verify -archive "$work/snapshot.nxb" -key-file "$work/snapshot.key")"
        backup_id="$(printf '%s\n' "$metadata" | jsonfilter -e '@.id')"
        case "$backup_id" in ''|*[!0-9a-f]*) fail 'Invalid NX snapshot ID.' ;; esac
        [ "${#backup_id}" -eq 32 ] || fail 'Invalid NX snapshot ID.'
        mkdir -m 700 "$work/snapshot"
        nx-controller restore -archive "$work/snapshot.nxb" -target "$work/snapshot" \
            -key-file "$work/snapshot.key" -confirm "$backup_id" >/dev/null
        nx_source="$work/snapshot"
        [ -s "$nx_source$database" ] || fail 'The verified snapshot contains no NX database.'
        keep_file "etc/nx-controller/nx.db" "$nx_source$database"
    else
        for service in admin jobs registration enrollment; do
            [ "$(uci -q get "nx_controller.$service.enabled" || :)" != 1 ] ||
                fail 'NX Controller is enabled but its database is missing. Recover the NX backup first.'
        done
    fi
    for name in \
        etc/config/nx_backup etc/config/nx_controller etc/config/nx_wireguard \
        etc/nx-controller/ca.pem etc/nx-controller/ca.key etc/nx-controller/tls-chain.pem \
        etc/nx-controller/tls.key etc/nx-controller/registration.token \
        etc/nx-controller/server-public.key etc/nx-controller/enrollment.pem \
        etc/nx-controller/enrollment.key etc/nx-wireguard/server.key etc/nx-wireguard/plan.json
    do
        keep_file "$name" "$nx_source/$name"
    done
fi

# Include only listed regular files. Preserve their modes, with no links,
# directory traversal, package working directories, or raw SQLite journals.
[ -s "$manifest" ] || fail 'There are no router settings to retain.'
tar -czf "$archive" -C "$stage" -T "$manifest"
tar -tzf "$archive" >"$work/archived-paths"
cmp -s "$manifest" "$work/archived-paths" || fail 'The recovery archive failed its path check.'
[ "$(stat -c '%s' -- "$archive")" -le 16777216 ] || fail 'The recovery archive exceeds 16 MiB.'

if [ "$action" = --check ]; then
    printf 'Image and recovery archive verified for %s. Flash contents unchanged.\n' "$board"
    exit 0
fi
printf 'Upgrading %s and restoring the selected router settings at first boot.\n' "$board"
sysupgrade -n -f "$archive" "$image"
