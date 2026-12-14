#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SRC="$(cd "$(dirname "$0")" && pwd)"
MODE="$1"
RUN="$2"
[[ "$MODE" = source && "$RUN" =~ ^openwrt-25\.12\.6_source_[0-9a-f]{32}$ ]] || exit 41

DEST="$HOME/OpenWrt-Builder-work/bpi-r4-pro-8x-source-kit"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    DEST+="-nx-controller"
fi
mkdir -p "$DEST"
exec 9>"$DEST.lock"
flock -n 9 || { echo 'ERROR: a BPI-R4 Pro 8X source build is already running in WSL.' >&2; exit 42; }

rsync -a --delete --exclude=/work/ --exclude=/output/ \
    --exclude=/build-source.log "$SRC/" "$DEST/"
mkdir -p "$DEST/common"
cp -- "$SRC/../../app/bpi_delivery.py" "$DEST/common/"
cp -- "$SRC/../netis-nx31-buildkit/"{resolve-build-releases.py,prepare-source-packages.py,check-package-list.py} "$DEST/common/"
cp -- "$SRC/../netis-nx31-buildkit/overlay/usr/lib/openwrt-builder/dnsmasq-reload" "$DEST/common/"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    cp -- "$SRC/../netis-nx31-buildkit/"{prepare-cronet-source.py,stage-nx-agent-source.sh,validate-enrollment-profile.py} "$DEST/common/"
    cp -- "$SRC/../netis-nx31-buildkit/patches/800-crond-job-start-debug.patch" "$DEST/common/"
    rsync -a --delete "$SRC/../netis-nx31-buildkit/package/nx-wireguard-openwrt/" "$DEST/common/nx-wireguard-openwrt/"
    export NX_AGENT_SOURCE_DIR="$SRC/../../nx-controller"
fi

cd "$DEST"
set +e
bash ./build-source.sh "$RUN" 2>&1 | tee build-source.log
STATUS=("${PIPESTATUS[@]}")
set -e
printf 'BUILD_EXIT_CODE=%s\n' "${STATUS[0]}"
[ "${STATUS[0]}" -eq 0 ] || exit "${STATUS[0]}"
[ "${STATUS[1]}" -eq 0 ] || exit "${STATUS[1]}"

[ -d "$DEST/output/$RUN" ] || { echo 'ERROR: BPI build did not create its result folder.' >&2; exit 43; }
mkdir -p "$SRC/work/pending-results"
PENDING="$SRC/work/pending-results/$RUN"
mkdir "$PENDING"
rsync -r --no-perms --no-owner --no-group "$DEST/output/$RUN/" "$PENDING/"
printf 'BUILDER_RUN_COMPLETE=%s\n' "$RUN"
