# OpenWrt preinit restores /sysupgrade.tgz, /tmp/sysupgrade.tar, or both.
# Read the same formats and return UCI package names without extracting files.
netis_archive_configs() {
    local names
    names=$(tar "$1" "$2") || return 1
    printf '%s\n' "$names" | sed -n 's|^\(\./\)*/*etc/config/\([a-zA-Z0-9_-]*\)$|\2|p'
}

netis_kept_configs() {
    if [ -s /sysupgrade.tgz ]; then netis_archive_configs -tzf /sysupgrade.tgz || return 1; fi
    if [ -s /tmp/sysupgrade.tar ]; then netis_archive_configs -tf /tmp/sysupgrade.tar || return 1; fi
    return 0
}

netis_restored() {
    printf '%s\n' "$restored_configs" | grep -Fxq "$1"
}
