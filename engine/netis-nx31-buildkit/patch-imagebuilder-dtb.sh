#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

restore_dtb() {
    local original cached
    for original in "$1"/build_dir/target-*/linux-mediatek_filogic/image-mt7981b-netis-nx31.dtb.builder-original; do
        cached="${original%.builder-original}"
        if [ "$original" -ef "$cached" ]; then
            rm -- "$original"
        else
            mv -f -- "$original" "$cached"
        fi
    done
}

# Recover the official DTB left by an interrupted previous run.
restore_dtb "$1"
if [ "${2:-}" = restore ]; then
    exit 0
fi

dtbs=("$1"/build_dir/target-*/linux-mediatek_filogic/image-mt7981b-netis-nx31.dtb)
[ "${#dtbs[@]}" -eq 1 ] || fail "expected one precompiled Netis NX31 device tree in ImageBuilder."
dtb="${dtbs[0]}"
compatible="$(fdtget -t s "$dtb" / compatible)" || fail 'cannot inspect ImageBuilder device tree.'
[[ "$compatible" == 'netis,nx31 '* ]] || fail "unexpected device tree: $compatible"

layouts=()
for volume in ubootenv ubootenv2; do
    node="$(fdtget -t s "$dtb" /__symbols__ "ubi_$volume")" ||
        fail "missing expected UBI volume $volume."
    [ "$(fdtget -t s "$dtb" "$node" volname)" = "$volume" ] ||
        fail "unexpected UBI volume at $node."
    children="$(fdtget -l "$dtb" "$node")" || fail "cannot inspect UBI volume $volume."
    if grep -Fxq nvmem-layout <<< "$children"; then
        layout="$node/nvmem-layout"
        [ "$(fdtget -t s "$dtb" "$layout" compatible)" = 'u-boot,env-redundant-bool' ] ||
            fail "unexpected NVMEM layout at $layout."
        layouts+=("$layout")
    fi
done

if [ "${#layouts[@]}" -gt 0 ]; then
    # Edit a temporary copy so a failed transformation cannot poison the cache.
    edited="$(mktemp -- "$dtb.XXXXXX")"
    trap 'rm -f -- "$edited"' EXIT
    cp -p -- "$dtb" "$edited"
    fdtput -r "$edited" "${layouts[@]}"
    ln -- "$dtb" "$dtb.builder-original"
    mv -f -- "$edited" "$dtb"
fi
printf 'NX31 device tree: disabled NVMEM parsing for ubootenv and ubootenv2.\n'
