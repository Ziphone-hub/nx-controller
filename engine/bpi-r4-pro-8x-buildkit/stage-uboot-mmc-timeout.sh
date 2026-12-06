#!/usr/bin/env bash

# The caller holds the shared BPI source lock and runs cleanup on EXIT.
stage_bpi_mmc_timeout_patch() {
    local source_dir="$1" patch_dir kit_dir temp_patch
    patch_dir="$source_dir/package/boot/uboot-mediatek/patches"
    kit_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || return 1
    BPI_MMC_TIMEOUT_PATCH_CONTENT="$kit_dir/uboot-mmc-timeout.patch"
    BPI_MMC_TIMEOUT_PATCH_STAGED="$patch_dir/z90-openwrt-builder-mmc-timeout.patch"

    if [[ -L "$BPI_MMC_TIMEOUT_PATCH_STAGED" ]] ||
        { [[ -e "$BPI_MMC_TIMEOUT_PATCH_STAGED" ]] &&
          ! cmp -s -- "$BPI_MMC_TIMEOUT_PATCH_CONTENT" "$BPI_MMC_TIMEOUT_PATCH_STAGED"; }; then
        printf 'ERROR: Conflicting U-Boot patch: %s\n' "$BPI_MMC_TIMEOUT_PATCH_STAGED" >&2
        return 1
    fi

    if [[ ! -e "$BPI_MMC_TIMEOUT_PATCH_STAGED" ]]; then
        temp_patch="$(mktemp -- "${patch_dir%/*}/.openwrt-builder-mmc-timeout.XXXXXX")" || return 1
        if ! install -m 0644 -- "$BPI_MMC_TIMEOUT_PATCH_CONTENT" "$temp_patch" ||
            ! ln -T -- "$temp_patch" "$BPI_MMC_TIMEOUT_PATCH_STAGED"; then
            rm -f -- "$temp_patch"
            return 1
        fi
        rm -- "$temp_patch" || return 1
    fi
    printf 'Staged U-Boot MMC erase timeout fix for the BPI bootloaders.\n'
}

cleanup_bpi_mmc_timeout_patch() {
    if [[ -n "${BPI_MMC_TIMEOUT_PATCH_STAGED:-}" &&
          -f "$BPI_MMC_TIMEOUT_PATCH_STAGED" && ! -L "$BPI_MMC_TIMEOUT_PATCH_STAGED" ]] &&
        cmp -s -- "$BPI_MMC_TIMEOUT_PATCH_CONTENT" "$BPI_MMC_TIMEOUT_PATCH_STAGED"; then
        rm -- "$BPI_MMC_TIMEOUT_PATCH_STAGED"
    fi
}
