#!/usr/bin/env bash
# Build in this user's private Linux workspace; export only the finished bundles.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ $# != 3 || ! "$1" =~ ^(ipk|apk|both)$ ]]; then
    echo "Usage: $0 ipk|apk|both PUBLIC_DISCOVERY_PROFILE EMPTY_OUTPUT_DIRECTORY" >&2
    exit 2
fi
format=$1
project=$(cd "$(dirname "$0")/.." && pwd)
profile=$(realpath -e "$2")
out=$(realpath -m "$3")
[[ ! -L "$3" ]] || { echo "Choose an output directory, not a symlink." >&2; exit 2; }
work=${NX_PACKAGE_WORK:-"$HOME/OpenWrt-Builder-work/nx-connect-packages"}
mkdir -p "$work"
lock_id=$(printf '%s' "$out" | sha256sum | cut -d' ' -f1)
exec 7>"$work/output-$lock_id.lock"
flock -n 7 || { echo 'Another build is writing to this directory.' >&2; exit 2; }
[[ ! -e "$out" || ( -d "$out" && -z "$(ls -A "$out")" ) ]] ||
    { echo "Choose an empty or new output directory." >&2; exit 2; }
job=$(mktemp -d "$work/build.XXXXXXXX")
mkdir -p "$(dirname "$out")"
export_dir=$(mktemp -d "$(dirname "$out")/.nx-connect-export.XXXXXXXX")
trap 'rm -rf -- "$job" "$export_dir"' EXIT
keys=${NX_PACKAGE_SIGNING_DIR:-"$HOME/.local/share/nx-controller/package-signing"}
formats=("$format")
[[ "$format" != both ]] || formats=(ipk apk)
web="$export_dir/LuCI"
repository="$export_dir/Repository"
feed_releases=()
mkdir "$web"
install -m 644 "$project/docs/filogic-luci-ru.md" "$web/README-RU.md"
for fmt in "${formats[@]}"; do
    baseline=()
    while :; do
        attempt=$(mktemp -d "$job/$fmt.XXXXXXXX")
        report="$attempt/versions.json"
        # OpenWrt checks umask and embeds file modes in the generated packages.
        # Each SDK runs inside its own mode-0700 directory.
        (umask 022; python3 "$project/tools/filogic-release.py" "$fmt" --work "$attempt/sdk" --report "$report" "${baseline[@]}")
        sdk=$(jq -er '.sdk.path' "$report")
        go_recipe=$(jq -er '.go.recipe' "$report")
        go_binary=$(jq -er '.go.binary' "$report")
        version=$(jq -er '.version' "$report")
        printf 'Building NX Connect %s for OpenWrt %s (%s)\n' "$fmt" "$version" "$(jq -er '.kernel_abi' "$report")"
        (umask 022; bash "$project/tools/build-filogic-packages.sh" "$sdk" "$go_recipe" "$go_binary" "$profile" "$attempt/inputs")
        if python3 "$project/tools/filogic-offline.py" "$fmt" "$report" "$attempt/inputs" "$keys"; then
            break
        else
            result=$?
        fi
        if [[ "$result" != 65 || ${#baseline[@]} != 0 || "$version" == "$(jq -er '.baseline' "$report")" ]]; then
            exit "$result"
        fi
        printf 'Dependency conflict on %s. Trying the hardware-tested baseline.\n' "$version" >&2
        baseline=(--baseline)
    done
    python3 "$project/tools/bundle-filogic-packages.py" "$export_dir" --report "$report" --inputs "$attempt/inputs"
    python3 "$project/tools/filogic-feed.py" "$report" "$attempt/inputs" "$repository" "$keys"
    feed_releases+=(--release "$version" "$(cat "$attempt/inputs/packages/kernel.version")" "$(cat "$attempt/inputs/profile.sha256")")
    archive="$export_dir/NX-BPI-Connect-$version-${fmt^^}.tar.gz"
    if [[ "$fmt" == ipk ]]; then
        python3 "$project/tools/filogic-luci.py" ipk "$archive" "$web"
    else
        python3 "$project/tools/filogic-luci-apk.py" "$archive" "$web" \
            --sign-key "$keys/nx-local-apk.pem" --apk "$sdk/staging_dir/host/bin/apk"
    fi
    (cd "$web" && sha256sum "NX-Connect-LuCI-$version.$fmt" > "NX-Connect-LuCI-$version.$fmt.sha256")
done
python3 "$project/tools/make-nx-connect-installer.py" "$repository" "$export_dir/install-my-nx-connect.sh" "${feed_releases[@]}"
install -m 755 "$project/tools/install-nx-connect-feed.sh" "$export_dir/install-nx-connect-feed.sh"
install -m 644 "$project/docs/filogic-repository-ru.md" "$export_dir/Repository-README.md"
install -m 755 "$project/tools/install-nx-connect.sh" "$export_dir/install-nx-connect.sh"
if [[ -d "$out" ]]; then rmdir -- "$out"; fi
mv -T -- "$export_dir" "$out"
