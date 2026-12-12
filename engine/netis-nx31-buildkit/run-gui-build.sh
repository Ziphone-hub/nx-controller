#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SRC="$(cd "$(dirname "$0")" && pwd)"
[ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ -n "$3" ]; } || exit 41
MODE="$1"
RUN="$2"
DISCOVERY_INPUT="${3:-}"
if [ -n "${NETIS_WIFI_PSK_FILE:-}" ]; then
    wifi_seed="$(readlink -f -- "$NETIS_WIFI_PSK_FILE")" || exit 41
    case "$wifi_seed" in
        "$SRC/"*) echo 'ERROR: keep the Netis Wi-Fi credential outside the build kit.' >&2; exit 41 ;;
    esac
fi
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

backup_filter=()
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    [ "$MODE" = source ] || { echo 'ERROR: NX Controller requires a source build.' >&2; exit 41; }
    [[ "$RUN" != *-with-backup_* ]] || { echo 'ERROR: NX Controller source builds do not accept a backup archive.' >&2; exit 41; }
    DEST="$HOME/OpenWrt-Builder-work/nx-controller-netis-nx31-source-kit"
    backup_filter+=(--exclude=/backup)
    export NX_AGENT_SOURCE_DIR="$SRC/../../nx-controller"
fi
[ -z "$DISCOVERY_INPUT" ] || [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ] || {
    echo 'ERROR: NX Controller source builds are required for a public discovery profile.' >&2
    exit 41
}

# Serialize access to this mode's WSL cache across app instances.
mkdir -p "$DEST"
exec 9>"$DEST.lock"
flock -n 9 || { echo 'ERROR: a build of this type is already running in WSL.' >&2; exit 42; }

result_root="$DEST/output"
build_args=("$RUN")
if [ -n "$DISCOVERY_INPUT" ] || [ -n "${NETIS_WIFI_PSK_FILE:-}" ]; then
    mkdir -p "$DEST/work"
    result_root="$(mktemp -d "$DEST/work/.gui-result.XXXXXXXXXX")"
    trap 'rm -rf -- "$result_root"' EXIT
    export OPENWRT_BUILDER_CLI_OUTPUT_ROOT="$result_root"
fi
if [ -n "$DISCOVERY_INPUT" ]; then
    python3 "$SRC/validate-enrollment-profile.py" --discovery --public-copy "$result_root/discovery.json" -- "$DISCOVERY_INPUT"
    build_args+=(--public-discovery)
fi

rsync -a --delete \
    --exclude=/work/ --exclude=/output/ \
    --exclude=/overlay/etc/nx-enrollment/ --exclude=/overlay/etc/nx-discovery/ \
    --exclude=/build.log --exclude=/build-source.log "${backup_filter[@]}" "$SRC/" "$DEST/"
cd "$DEST"
chmod +x check-config.sh check-package-list.py

set +e
bash "$SCRIPT" "${build_args[@]}" 2>&1 | tee "$LOG"
STATUS=("${PIPESTATUS[@]}")
set -e
printf 'BUILD_EXIT_CODE=%s\n' "${STATUS[0]}"
cp -f "$LOG" "$SRC/$LOG" || echo 'WARNING: could not copy the build log to Windows.' >&2
[ "${STATUS[0]}" -eq 0 ] || exit "${STATUS[0]}"
[ "${STATUS[1]}" -eq 0 ] || exit "${STATUS[1]}"

# Copy only this run. Windows publishes it after checking the image and saving the journal.
[ -d "$result_root/$RUN" ] || { echo 'ERROR: build did not create the requested output folder.' >&2; exit 43; }
mkdir -p "$SRC/work/pending-results"
PENDING="$SRC/work/pending-results/$RUN"
mkdir "$PENDING"
rsync -r --no-perms --no-owner --no-group "$result_root/$RUN/" "$PENDING/"
printf 'BUILDER_RUN_COMPLETE=%s\n' "$RUN"
