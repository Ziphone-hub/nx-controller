read_netis_wifi_seed() {
    local seed="${NETIS_WIFI_PSK_FILE:-}" directory size
    netis_wifi_psk=
    WIFI_FLAVOR=
    [ -n "$seed" ] || return 0
    set +x
    if [[ -n "${ROOT:-}" && "$seed" == "$ROOT/"* ]]; then
        fail 'Keep the Netis Wi-Fi credential outside the build kit.'
    fi
    directory="$(dirname -- "$seed")"
    [ -d "$directory" ] && [ ! -L "$directory" ] &&
        [ "$(stat -c '%u:%a' -- "$directory")" = "$(id -u):700" ] &&
        [ -f "$seed" ] && [ ! -L "$seed" ] &&
        [ "$(readlink -f -- "$seed")" = "$seed" ] &&
        [ "$(stat -c '%u:%a:%h' -- "$seed")" = "$(id -u):600:1" ] ||
        fail 'The Netis Wi-Fi credential requires a private regular file and directory.'
    size="$(stat -c '%s' -- "$seed")"
    if { [ "$size" = 64 ] || [ "$size" = 65 ]; } &&
        LC_ALL=C grep -aExq '[0-9a-f]{64}' "$seed"; then
        netis_wifi_psk="$(<"$seed")"
        [ "${#netis_wifi_psk}" -eq 64 ] || fail 'The Netis Wi-Fi credential is invalid.'
        WIFI_FLAVOR=-private-wifi
    else
        fail 'The Netis Wi-Fi credential is invalid.'
    fi
}

verify_netis_wifi_seed() {
    local seed="$1/etc/openwrt-builder/wifi-psk"
    if [ -n "$netis_wifi_psk" ]; then
        [ -f "$seed" ] && [ ! -L "$seed" ] &&
            [ "$(stat -c '%a' -- "$seed")" = 600 ] &&
            printf '%s\n' "$netis_wifi_psk" | cmp -s -- - "$seed" ||
            fail 'The assembled firmware is missing the private Netis Wi-Fi credential or its permissions are incorrect.'
    else
        [ ! -e "$seed" ] && [ ! -L "$seed" ] ||
            fail 'A private Wi-Fi credential appeared in a general Netis firmware build.'
    fi
}

# Windows files mounted without WSL metadata appear as mode 0777.
stage_netis_overlay() {
    local source="$1" destination="$2"
    shift 2
    mkdir -p -- "$destination"
    rsync -a --chmod=D755,F644 --exclude=/etc/nx-enrollment/ --exclude=/etc/nx-discovery/ \
        --exclude=/etc/openwrt-builder/wifi-psk "$@" -- "$source/" "$destination/"
    if [ -n "${netis_wifi_psk:-}" ]; then
        mkdir -p -- "$destination/etc/openwrt-builder"
        (umask 077; set -o noclobber; printf '%s\n' "$netis_wifi_psk" > "$destination/etc/openwrt-builder/wifi-psk")
    fi
    chmod 0755 "$destination"
    find "$destination/etc/uci-defaults" "$destination/etc/hotplug.d" \
        -type f -exec chmod 0755 {} +
    chmod 0755 "$destination/usr/lib/openwrt-builder/dnsmasq-reload"
    chmod 0755 "$destination/usr/lib/openwrt-builder/init-wifi"
}
