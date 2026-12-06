#!/usr/bin/env bash
set -euo pipefail

source_dir="$1"
version="$2"
architecture="$3"
out="$4"
jobs="$5"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
apk="$source_dir/staging_dir/host/bin/apk"

if [ ! -x "$apk" ]; then
    printf '\nPreparing the OpenWrt host APK tool for the signed package check...\n'
    make -C "$source_dir" -j"$jobs" tools/install
    make -C "$source_dir" -j"$jobs" package/system/apk/host/compile
fi

python3 "$root/compare-repository-versions.py" "$apk" "$out" \
    --source "$source_dir" --version "$version" --architecture "$architecture"
