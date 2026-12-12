#!/usr/bin/env bash

# The caller holds the shared BPI source lock and runs cleanup on EXIT.
stage_bpi_uboot_led_off_patch() {
    local source_dir="$1" patch_dir kit_dir temp_patch
    patch_dir="$source_dir/package/boot/uboot-mediatek/patches"
    kit_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || return 1
    BPI_UBOOT_LED_PATCH_CONTENT="$kit_dir/uboot-bpi-r4-pro-8x-led-off.patch"
    BPI_UBOOT_LED_PATCH_STAGED="$patch_dir/z91-openwrt-builder-bpi-r4-pro-8x-led-off.patch"

    if [[ -L "$BPI_UBOOT_LED_PATCH_STAGED" ]] ||
        { [[ -e "$BPI_UBOOT_LED_PATCH_STAGED" ]] &&
          ! cmp -s -- "$BPI_UBOOT_LED_PATCH_CONTENT" "$BPI_UBOOT_LED_PATCH_STAGED"; }; then
        printf 'ERROR: Conflicting BPI LED U-Boot patch: %s\n' "$BPI_UBOOT_LED_PATCH_STAGED" >&2
        return 1
    fi

    if [[ ! -e "$BPI_UBOOT_LED_PATCH_STAGED" ]]; then
        temp_patch="$(mktemp -- "${patch_dir%/*}/.openwrt-builder-bpi-led-off.XXXXXX")" || return 1
        if ! install -m 0644 -- "$BPI_UBOOT_LED_PATCH_CONTENT" "$temp_patch" ||
            ! ln -T -- "$temp_patch" "$BPI_UBOOT_LED_PATCH_STAGED"; then
            rm -f -- "$temp_patch"
            return 1
        fi
        rm -- "$temp_patch" || return 1
    fi
    printf 'Staged the BPI-R4 Pro 8X front-panel LED policy for U-Boot.\n'
}

cleanup_bpi_uboot_led_off_patch() {
    if [[ -n "${BPI_UBOOT_LED_PATCH_STAGED:-}" &&
          -f "$BPI_UBOOT_LED_PATCH_STAGED" && ! -L "$BPI_UBOOT_LED_PATCH_STAGED" ]] &&
        cmp -s -- "$BPI_UBOOT_LED_PATCH_CONTENT" "$BPI_UBOOT_LED_PATCH_STAGED"; then
        rm -- "$BPI_UBOOT_LED_PATCH_STAGED"
    fi
}

verify_bpi_uboot_led_off() {
    local source_dir="$1" medium led
    local -a dtbs
    for medium in sdmmc snand emmc; do
        dtbs=("$source_dir"/build_dir/target-*/u-boot-mt7988_bananapi_bpi-r4-pro-8x-"$medium"/u-boot-*/dts/dt.dtb)
        if [[ "${#dtbs[@]}" -ne 1 || ! -s "${dtbs[0]}" ]]; then
            printf 'ERROR: Missing unique generated BPI %s U-Boot device tree.\n' "$medium" >&2
            return 1
        fi
        for led in act err; do
            if ! fdtget -p "${dtbs[0]}" "/leds/led-$led" | grep -Fxq 'nx,force-off'; then
                printf 'ERROR: The BPI %s U-Boot device tree lacks the %s LED policy.\n' "$medium" "$led" >&2
                return 1
            fi
        done
    done
    printf 'Verified the front-panel LED policy in SD, SPI-NAND and eMMC U-Boot.\n'
}
