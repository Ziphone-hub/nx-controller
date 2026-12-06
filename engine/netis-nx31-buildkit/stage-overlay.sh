# Windows files mounted without WSL metadata appear as mode 0777.
stage_netis_overlay() {
    local source="$1" destination="$2"
    shift 2
    mkdir -p -- "$destination"
    rsync -a --chmod=D755,F644 "$@" -- "$source/" "$destination/"
    chmod 0755 "$destination"
    find "$destination/etc/uci-defaults" "$destination/etc/hotplug.d" \
        -type f -exec chmod 0755 {} +
    chmod 0755 "$destination/usr/lib/openwrt-builder/dnsmasq-reload"
}
