#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "$1" in
    imagebuilder)
        script=build.sh
        mode=fast
        mode_label='Быстрая (ImageBuilder)'
        legacy_log=build.log
        run_mode=
        ;;
    source)
        script=build-source.sh
        mode=source
        mode_label='Из исходников'
        legacy_log=build-source.log
        run_mode=source_
        ;;
    *) echo 'ERROR: invalid CLI build mode.' >&2; exit 1 ;;
esac

source "$ROOT/versions.conf"
VERSION="$OPENWRT_VERSION"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    [ "$mode" = source ] || { echo 'ERROR: NX Controller requires a source build.' >&2; exit 1; }
    VERSION="${NX_CONTROLLER_OPENWRT_VERSION:?Select a stable OpenWrt version for the NX Controller source profile.}"
fi
[[ "$VERSION" =~ ^25\.12\.[0-9]+$ ]] ||
    { echo "ERROR: unsupported OpenWrt version $VERSION." >&2; exit 1; }
FLAVOR=
if [ -s "$ROOT/backup/backup-OpenWrt.tar.gz" ]; then FLAVOR=-with-backup; fi

id="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
RUN="openwrt-${VERSION}${FLAVOR}_${run_mode}$id"
OUTPUT="$ROOT/output"
mkdir -p "$OUTPUT"
STAGING="$(mktemp -d "$OUTPUT/.cli-XXXXXXXXXX")"
LOG="$STAGING/build.log"

cleanup() {
    local pending_log
    if [ -f "$LOG" ]; then
        if pending_log="$(mktemp "$ROOT/.$legacy_log-XXXXXXXXXX")"; then
            if ! cp -- "$LOG" "$pending_log" || ! mv -fT -- "$pending_log" "$ROOT/$legacy_log"; then
                rm -f -- "$pending_log"
                echo "WARNING: could not save $legacy_log." >&2
            fi
        else
            echo "WARNING: could not save $legacy_log." >&2
        fi
    fi
    if [[ "$STAGING" == "$OUTPUT"/.cli-* ]]; then rm -rf -- "$STAGING"; fi
}
trap cleanup EXIT

printf 'OpenWrt %s, Netis NX31\nРежим сборки — %s\nНачало — %s\n\n' \
    "$VERSION" "$mode_label" "$(date '+%Y-%m-%d %H:%M:%S %z')" | tee "$LOG"
OPENWRT_BUILDER_CLI_OUTPUT_ROOT="$STAGING" bash "$ROOT/$script" "$RUN" 2>&1 | tee -a "$LOG"

RESULT="$STAGING/$RUN"
IMAGE="netis-nx31-openwrt-$VERSION-podkop-amneziawg$FLAVOR-squashfs-sysupgrade.itb"
(cd "$RESULT" && sha256sum --check "$IMAGE.sha256") 2>&1 | tee -a "$LOG"

read -r day clock offset <<< "$(date '+%Y-%m-%d %H-%M-%S %z')"
NAME="openwrt-${VERSION}${FLAVOR}_${day}_${clock}_${mode}_${id:0:12}"
printf '\nОкончание — %s %s %s\nПапка результата — %s\n' \
    "$day" "${clock//-/:}" "$offset" "$OUTPUT/$NAME" | tee -a "$LOG"

cp -- "$LOG" "$RESULT/build.log"
mv -T --no-clobber "$RESULT" "$OUTPUT/$NAME"
if [ -e "$RESULT" ]; then
    echo "ERROR: result folder already exists: $OUTPUT/$NAME." | tee -a "$LOG" >&2
    exit 1
fi
