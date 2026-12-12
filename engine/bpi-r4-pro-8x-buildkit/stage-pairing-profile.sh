#!/usr/bin/env bash

BPI_PAIRING_PROFILE_IMAGE_PATH=usr/share/nx-controller/bpi-public-discovery.json

# The caller holds the BPI source lock. The hard link identifies our overlay
# after an interruption even if the next build uses a different profile.
stage_bpi_pairing_profile() {
    local source="$1" work="$2" validator="$3" input="$4" overlay stage
    overlay="$source/files/$BPI_PAIRING_PROFILE_IMAGE_PATH"
    stage="$work/.openwrt-builder-bpi-pairing.json"
    [[ ! -L "$overlay" && "$(realpath -m -- "$overlay")" = "$overlay" ]] &&
        [[ ! -L "$stage" && ( ! -e "$stage" || -f "$stage" ) ]] || {
        printf 'ERROR: Unsafe BPI pairing profile staging path.\n' >&2
        return 1
    }
    if [[ -e "$overlay" && ! "$overlay" -ef "$stage" ]]; then
        printf 'ERROR: Refusing to replace an unrelated BPI pairing profile overlay.\n' >&2
        return 1
    fi
    BPI_PAIRING_PROFILE_OVERLAY="$overlay"
    BPI_PAIRING_PROFILE_STAGE="$stage"
    cleanup_bpi_pairing_profile || return 1
    [[ -n "$input" ]] || return 0
    [[ "$input" = /* ]] || {
        printf 'ERROR: The BPI pairing profile path must be absolute.\n' >&2
        return 1
    }

    python3 "$validator" --discovery --public-copy "$BPI_PAIRING_PROFILE_STAGE" -- "$input" || return 1
    mkdir -p -- "${BPI_PAIRING_PROFILE_OVERLAY%/*}" &&
        ln -T -- "$BPI_PAIRING_PROFILE_STAGE" "$BPI_PAIRING_PROFILE_OVERLAY"
}

cleanup_bpi_pairing_profile() {
    if [[ -n "${BPI_PAIRING_PROFILE_STAGE:-}" && -f "$BPI_PAIRING_PROFILE_STAGE" && ! -L "$BPI_PAIRING_PROFILE_STAGE" ]]; then
        if [[ ! -L "$BPI_PAIRING_PROFILE_OVERLAY" && "$BPI_PAIRING_PROFILE_OVERLAY" -ef "$BPI_PAIRING_PROFILE_STAGE" ]]; then
            rm -- "$BPI_PAIRING_PROFILE_OVERLAY" || return 1
        fi
        rm -- "$BPI_PAIRING_PROFILE_STAGE" || return 1
    fi
}

verify_bpi_pairing_profile() {
    local image="$1/$BPI_PAIRING_PROFILE_IMAGE_PATH"
    if [[ ! -f "$BPI_PAIRING_PROFILE_STAGE" ]]; then
        [[ ! -e "$image" && ! -L "$image" ]] || {
            printf 'ERROR: Unexpected BPI pairing profile in the unpaired root filesystem.\n' >&2
            return 1
        }
        return 0
    fi
    [[ -f "$image" && ! -L "$image" ]] &&
        [[ "$(stat -c '%a' -- "$image")" = 644 ]] &&
        cmp -s -- "$BPI_PAIRING_PROFILE_STAGE" "$image" || {
        printf 'ERROR: The assembled BPI pairing profile differs from the verified source.\n' >&2
        return 1
    }
    sha256sum -- "$image" | cut -d ' ' -f 1
}
