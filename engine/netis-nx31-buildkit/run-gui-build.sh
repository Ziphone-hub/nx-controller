#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SRC="$(cd "$(dirname "$0")" && pwd)"
MODE="$1"
RUN="$2"
[[ "$RUN" =~ ^openwrt-25\.12\.[0-9]+(-with-backup)?_(source_)?[0-9a-f]{32}$ ]] || exit 41
case "$MODE" in
    imagebuilder)
        DEST="$HOME/OpenWrt-Builder-work/netis-nx31-buildkit"
        SCRIPT=build.sh
        LOG=build.log
        ;;
    source)
        DEST="$HOME/OpenWrt-Builder-work/netis-nx31-source-kit"
        SCRIPT=build-source.sh
        LOG=build-source.log
        ;;
    *) exit 41 ;;
esac

if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    [ "$MODE" = source ] || { echo 'ERROR: NX Controller requires a source build.' >&2; exit 41; }
    DEST="$HOME/OpenWrt-Builder-work/nx-controller-netis-nx31-source-kit"
    export NX_AGENT_SOURCE_DIR="$SRC/../../nx-controller"
fi

# Serialize access to this mode's WSL cache across app instances.
mkdir -p "$DEST"
exec 9>"$DEST.lock"
flock -n 9 || { echo 'ERROR: a build of this type is already running in WSL.' >&2; exit 42; }
rsync -a --delete \
    --exclude=/work/ --exclude=/output/ \
    --exclude=/build.log --exclude=/build-source.log "$SRC/" "$DEST/"
cd "$DEST"
chmod +x check-config.sh check-package-list.py

set +e
bash "$SCRIPT" "$RUN" 2>&1 | tee "$LOG"
STATUS=("${PIPESTATUS[@]}")
set -e
printf 'BUILD_EXIT_CODE=%s\n' "${STATUS[0]}"
cp -f "$LOG" "$SRC/$LOG" || echo 'WARNING: could not copy the build log to Windows.' >&2
[ "${STATUS[0]}" -eq 0 ] || exit "${STATUS[0]}"
[ "${STATUS[1]}" -eq 0 ] || exit "${STATUS[1]}"

# Copy only this run. Windows publishes it after checking the image and saving the journal.
[ -d "$DEST/output/$RUN" ] || { echo 'ERROR: build did not create the requested output folder.' >&2; exit 43; }
mkdir -p "$SRC/work/pending-results"
PENDING="$SRC/work/pending-results/$RUN"
mkdir "$PENDING"
rsync -r --no-perms --no-owner --no-group "$DEST/output/$RUN/" "$PENDING/"
printf 'BUILDER_RUN_COMPLETE=%s\n' "$RUN"
