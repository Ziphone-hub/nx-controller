#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT="$ROOT/output"
enrollment=0
discovery=0
case "${1:-}" in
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
    enrolled-source)
        if [ "$#" -ne 3 ]; then
            echo 'Usage: run-cli-build.sh enrolled-source PROFILE_JSON PRIVATE_OUTPUT_DIR' >&2
            exit 1
        fi
        umask 077
        enrollment=1
        profile_input="$2"
        resolved_profile="$(realpath -e -- "$profile_input" 2>/dev/null)" ||
            { echo 'ERROR: enrollment profile not found.' >&2; exit 1; }
        case "$resolved_profile" in
            "$ROOT/"*) echo 'ERROR: keep the enrollment profile outside the build kit.' >&2; exit 1 ;;
        esac
        python3 "$ROOT/validate-enrollment-profile.py" -- "$profile_input"
        script=build-source.sh
        mode=source
        mode_label='NX Controller из исходников, с индивидуальной регистрацией'
        legacy_log=
        run_mode=source_
        export NX_CONTROLLER_SOURCE=1
        if [ -L "$3" ] || ! OUTPUT="$(realpath -e -- "$3" 2>/dev/null)" ||
            [ ! -d "$OUTPUT" ] || [ "$(stat -c '%u:%a' -- "$OUTPUT")" != "$(id -u):700" ]; then
            echo 'ERROR: create an owner-only output directory (mode 0700) in WSL.' >&2
            exit 1
        fi
        case "$OUTPUT/" in
            "$ROOT/"*|"$HOME/OpenWrt-Builder-source/"*|"$HOME/OpenWrt-Builder-work/"*)
                echo 'ERROR: choose a private location outside the source and build folders.' >&2
                exit 1 ;;
        esac
        ;;
    discovery-source)
        if [ "$#" -ne 3 ]; then
            echo 'Usage: run-cli-build.sh discovery-source DISCOVERY_JSON OUTPUT_DIR' >&2
            exit 1
        fi
        discovery=1
        discovery_input="$2"
        OUTPUT="$3"
        [ -n "$OUTPUT" ] || { echo 'ERROR: a discovery output directory is required.' >&2; exit 1; }
        python3 "$ROOT/validate-enrollment-profile.py" --discovery -- "$discovery_input"
        script=build-source.sh
        mode=source
        mode_label='NX Controller из исходников, с подтверждением новых устройств'
        legacy_log=build-source.log
        run_mode=source_
        export NX_CONTROLLER_SOURCE=1
        ;;
    *) echo 'ERROR: invalid CLI build mode.' >&2; exit 1 ;;
esac

wifi_defaults="$ROOT/../../app/netis_wifi.py"
wifi_seed_dir=
if [ -n "${NETIS_WIFI_PSK_FILE:-}" ] || [ -f "$wifi_defaults" ]; then
    umask 077
    legacy_log=
fi

source "$ROOT/versions.conf"
VERSION="$OPENWRT_VERSION"
if [ "${NX_CONTROLLER_SOURCE:-0}" = 1 ]; then
    [ "$mode" = source ] || { echo 'ERROR: NX Controller requires a source build.' >&2; exit 1; }
    if [ -z "${NX_CONTROLLER_OPENWRT_VERSION:-}" ]; then
        NX_CONTROLLER_OPENWRT_VERSION="$(python3 "$ROOT/select-openwrt.py" --latest-compatible)"
        export NX_CONTROLLER_OPENWRT_VERSION
    fi
    VERSION="$NX_CONTROLLER_OPENWRT_VERSION"
    mode=nx-source
    if [ "$enrollment" = 1 ]; then
        mode=nx-enrolled-source
    elif [ "$discovery" = 1 ]; then
        mode=nx-discovery-source
    else
        mode_label='NX Controller из исходников, без архива настроек'
    fi
fi
[[ "$VERSION" =~ ^25\.12\.[0-9]+$ ]] ||
    { echo "ERROR: unsupported OpenWrt version $VERSION." >&2; exit 1; }
FLAVOR=
if [ "${NX_CONTROLLER_SOURCE:-0}" != 1 ] && [ -s "$ROOT/backup/backup-OpenWrt.tar.gz" ]; then FLAVOR=-with-backup; fi

id="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
RUN="openwrt-${VERSION}${FLAVOR}_${run_mode}$id"
mkdir -p "$OUTPUT"
STAGING="$(mktemp -d "$OUTPUT/.cli-XXXXXXXXXX")"
LOG="$STAGING/build.log"

cleanup() {
    local pending_log
    if [ -n "$legacy_log" ] && [ -f "$LOG" ]; then
        if pending_log="$(mktemp "$ROOT/.$legacy_log-XXXXXXXXXX")"; then
            if ! cp -- "$LOG" "$pending_log" || ! mv -fT -- "$pending_log" "$ROOT/$legacy_log"; then
                rm -f -- "$pending_log"
                echo "WARNING: could not save $legacy_log." >&2
            fi
        else
            echo "WARNING: could not save $legacy_log." >&2
        fi
    fi
    if [ -n "$wifi_seed_dir" ]; then
        rm -f -- "$wifi_seed_dir/wifi-psk"
        rmdir -- "$wifi_seed_dir"
    fi
    if [[ "$STAGING" == "$OUTPUT"/.cli-* ]]; then rm -rf -- "$STAGING"; fi
}
trap cleanup EXIT

if [ -z "${NETIS_WIFI_PSK_FILE:-}" ] && [ -f "$wifi_defaults" ]; then
    set +x
    wifi_seed_dir="$(mktemp -d /tmp/netis-wifi.XXXXXXXXXX)"
    export NETIS_WIFI_PSK_FILE="$wifi_seed_dir/wifi-psk"
    python3 -B "$wifi_defaults" > "$NETIS_WIFI_PSK_FILE"
fi
WIFI_FLAVOR=
if [ -n "${NETIS_WIFI_PSK_FILE:-}" ]; then
    fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
    source "$ROOT/stage-overlay.sh"
    read_netis_wifi_seed
    unset netis_wifi_psk
fi

if [ "$enrollment" = 1 ]; then
    python3 "$ROOT/validate-enrollment-profile.py" --private-copy "$STAGING/profile.json" -- "$profile_input"
elif [ "$discovery" = 1 ]; then
    python3 "$ROOT/validate-enrollment-profile.py" --discovery --public-copy "$STAGING/discovery.json" -- "$discovery_input"
fi

printf 'OpenWrt %s, Netis NX31\nРежим сборки — %s\nНачало — %s\n\n' \
    "$VERSION" "$mode_label" "$(date '+%Y-%m-%d %H:%M:%S %z')" | tee "$LOG"
build_args=("$RUN")
if [ "$enrollment" = 1 ]; then build_args+=(--private-enrollment); fi
if [ "$discovery" = 1 ]; then build_args+=(--public-discovery); fi
OPENWRT_BUILDER_CLI_OUTPUT_ROOT="$STAGING" bash "$ROOT/$script" "${build_args[@]}" 2>&1 | tee -a "$LOG"

RESULT="$STAGING/$RUN"
discovery_flavor=
if [ "$discovery" = 1 ]; then discovery_flavor=-nx-discovery; fi
IMAGE="netis-nx31-openwrt-$VERSION-podkop-amneziawg$FLAVOR$discovery_flavor$WIFI_FLAVOR-squashfs-sysupgrade.itb"
(cd "$RESULT" && sha256sum --check "$IMAGE.sha256") 2>&1 | tee -a "$LOG"

if [ "$enrollment" = 1 ]; then
    PUBLISH="$(mktemp -d "$STAGING/.publish-XXXXXXXXXX")"
    mv -- "$RESULT/$IMAGE" "$RESULT/$IMAGE.sha256" "$PUBLISH/"
    chmod 0600 "$PUBLISH/$IMAGE" "$PUBLISH/$IMAGE.sha256"
    install -m 0600 "$RESULT/Reports/source-build-info.txt" "$PUBLISH/source-build-info.txt"
    RESULT="$PUBLISH"
fi

read -r day clock offset <<< "$(date '+%Y-%m-%d %H-%M-%S %z')"
if [ -n "$WIFI_FLAVOR" ]; then chmod 0700 "$RESULT"; fi
NAME="openwrt-${VERSION}${FLAVOR}${WIFI_FLAVOR}_${day}_${clock}_${mode}_${id:0:12}"
printf '\nОкончание — %s %s %s\nПапка результата — %s\n' \
    "$day" "${clock//-/:}" "$offset" "$OUTPUT/$NAME" | tee -a "$LOG"

cp -- "$LOG" "$RESULT/build.log"
mv -T --no-clobber "$RESULT" "$OUTPUT/$NAME"
if [ -e "$RESULT" ]; then
    echo "ERROR: result folder already exists: $OUTPUT/$NAME." | tee -a "$LOG" >&2
    exit 1
fi
