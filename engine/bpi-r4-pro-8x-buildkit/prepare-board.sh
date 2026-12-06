#!/usr/bin/env bash

# Prepare the published Banana Pi backport in a dedicated WSL build tree.
prepare_bpi_tree() {
    local requested_work="$1" work_dir vendor_lock
    local vendor_url='https://github.com/BPI-SINOVOIP/bpirouteros.git'
    local openwrt_url='https://github.com/openwrt/openwrt.git'

    BPI_VENDOR_RELEASE='v1.6.1'
    BPI_VENDOR_REVISION='f6efe3b5a4f5df68327fc59a16639f527d349518'
    BPI_OPENWRT_REVISION='64900e756efa667774214f9c6b17c113222e01f7'
    BPI_VENDOR_BOARD='bpi-r4-pro'
    BPI_PROFILE='bananapi_bpi-r4-pro-8x'

    mkdir -p -- "$requested_work" || fail "Could not create BPI work directory: $requested_work"
    work_dir=$(realpath -e -- "$requested_work") || fail 'Could not resolve the BPI work directory.'
    [[ "$work_dir" != *[[:space:]]* && "$work_dir" != /mnt/* ]] || \
        fail 'BPI source builds require a Linux work directory without spaces.'
    BPI_VENDOR_DIR="$work_dir/bpirouteros-v1.6.1"
    SOURCE_DIR="$work_dir/openwrt-25.12.6"
    [[ ! -L "$BPI_VENDOR_DIR" && ! -L "$SOURCE_DIR" ]] || fail 'The BPI source paths must be real directories.'

    if [ ! -e "$BPI_VENDOR_DIR" ]; then
        git clone --config core.autocrlf=false --branch "$BPI_VENDOR_RELEASE" --depth 1 \
            "$vendor_url" "$BPI_VENDOR_DIR" || fail 'Could not download the Banana Pi source release.'
    fi
    [ -d "$BPI_VENDOR_DIR/.git" ] && \
        [ "$(git -C "$BPI_VENDOR_DIR" remote get-url origin)" = "$vendor_url" ] && \
        [ "$(git -C "$BPI_VENDOR_DIR" rev-parse HEAD)" = "$BPI_VENDOR_REVISION" ] && \
        git -C "$BPI_VENDOR_DIR" diff --quiet "$BPI_VENDOR_REVISION" -- || \
        fail 'The Banana Pi checkout does not match the pinned public release.'
    if [ -e "$SOURCE_DIR" ]; then
        [ -d "$SOURCE_DIR/.git" ] && \
            [ "$(git -C "$SOURCE_DIR" remote get-url origin)" = "$openwrt_url" ] && \
            [ "$(git -C "$SOURCE_DIR" rev-parse HEAD)" = "$BPI_OPENWRT_REVISION" ] || \
            fail 'The dedicated BPI OpenWrt checkout does not match the pinned upstream tree.'
    fi

    # The vendor feed link is relative to OpenWrt's feeds/ directory.
    local vendor_feed="$BPI_VENDOR_DIR/feeds/bpirouter"
    local feed_parent="$work_dir/feeds"
    [ ! -L "$feed_parent" ] && mkdir -p -- "$feed_parent" || \
        fail 'The local BPI feed directory is unavailable.'
    if [ ! -e "$feed_parent/bpirouter" ] && [ ! -L "$feed_parent/bpirouter" ]; then
        ln -s -- "$vendor_feed" "$feed_parent/bpirouter" || fail 'Could not link the local Banana Pi feed.'
    fi
    [ "$(realpath -e -- "$feed_parent/bpirouter")" = "$vendor_feed" ] || \
        fail 'The local Banana Pi feed does not match the pinned checkout.'

    vendor_lock="$BPI_VENDOR_DIR/RELEASE-INPUTS.lock.json"
    python3 - "$vendor_lock" "$BPI_VENDOR_RELEASE" "$BPI_OPENWRT_REVISION" \
        "$BPI_VENDOR_BOARD" "$openwrt_url" <<'PY' || fail 'The Banana Pi release lock is incompatible with the selected board.'
import json
import sys

path, release, revision, board, url = sys.argv[1:]
with open(path, encoding='utf-8') as stream:
    lock = json.load(stream)
expected = {'url': url, 'tag': 'v25.12.6', 'commit': revision}
if (lock.get('release') != release or lock.get('openwrt') != expected
        or lock.get('test_only') is not False or board not in lock.get('boards', [])
        or board in lock.get('boards_unbuildable_publicly', [])):
    raise SystemExit(1)
PY

    export BPI_VENDOR_RELEASE BPI_VENDOR_REVISION BPI_OPENWRT_REVISION BPI_VENDOR_BOARD BPI_PROFILE
    export SOURCE_DIR BPI_VENDOR_DIR
    # Keep one vendor lock from patch preparation through package editing and full build.
    source "$BPI_VENDOR_DIR/scripts/lib/openwrt-build-lock.sh"
    bpir_acquire_openwrt_build_lock "$SOURCE_DIR" || fail 'Could not lock the BPI OpenWrt build tree.'
    (
        cd "$BPI_VENDOR_DIR"
        env -u BPIR_OPENWRT_CLONE_URL -u BPIR_RELEASE_LOCK -u BPIR_TEST_AFTER_OPENWRT_LOCK \
            BPIR_BUILD_DIR="$BPI_VENDOR_DIR" BPIR_WORK_DIR="$SOURCE_DIR" \
            bash ./scripts/prepare.sh --board "$BPI_VENDOR_BOARD" --without-proprietary-ui
    ) || fail 'Banana Pi source preparation failed.'

    [ "$(git -C "$SOURCE_DIR" rev-parse HEAD)" = "$BPI_OPENWRT_REVISION" ] && \
        grep -Fxq "CONFIG_TARGET_mediatek_filogic_DEVICE_${BPI_PROFILE}=y" "$SOURCE_DIR/.config" && \
        grep -Fxq "board=$BPI_VENDOR_BOARD" "$SOURCE_DIR/.bpirouter-prepared-board" && \
        grep -Fxq 'ui_mode=none' "$SOURCE_DIR/.bpirouter-prepared-board" || \
        fail 'The prepared tree is not the expected BPI-R4 Pro 8X source configuration.'
    python3 - "$vendor_lock" "$SOURCE_DIR/feeds" <<'PY' || fail 'The OpenWrt feeds do not match the pinned Banana Pi release.'
import json
from pathlib import Path
import subprocess
import sys

with open(sys.argv[1], encoding='utf-8') as stream:
    lock = json.load(stream)
for feed in lock['feeds']:
    checkout = Path(sys.argv[2]) / feed['name']
    actual = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
    if actual != feed['commit']:
        raise SystemExit(f"Feed {feed['name']} is at {actual}, expected {feed['commit']}")
PY

    local vendor_default_tree="$BPI_VENDOR_DIR/openwrt"
    if [ ! -e "$vendor_default_tree" ] && [ ! -L "$vendor_default_tree" ]; then
        ln -sT -- "$SOURCE_DIR" "$vendor_default_tree" || fail 'Could not provide the vendor default source path.'
    fi
    [ -L "$vendor_default_tree" ] && [ "$(realpath -e -- "$vendor_default_tree")" = "$SOURCE_DIR" ] ||
        fail 'The vendor default source path refers to a different directory.'
    printf 'Banana Pi source release %s (%s); OpenWrt v25.12.6 (%s)\n' \
        "$BPI_VENDOR_RELEASE" "$BPI_VENDOR_REVISION" "$BPI_OPENWRT_REVISION"
}
