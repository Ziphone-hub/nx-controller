#!/bin/sh
# Add the owner's signed NX Connect repository on an existing Filogic router.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() { fail 'Usage: sh install-nx-connect-feed.sh BASE_URL (--key /trusted/public-key | --key-sha256 HEX) [--profile-sha256 HEX] [--kernel-version ABI]'; }
digest() { sha256sum "$1" | cut -d' ' -f1; }
valid_digest() {
    case "$1" in ''|*[!0-9a-f]*) return 1;; esac
    [ "${#1}" = 64 ]
}
fetch() {
    case "$1" in
        file://*) cp "${1#file://}" "$2" ;;
        https://*) wget -q -T 40 -O "$2" "$1" ;;
        *) return 1 ;;
    esac
}

[ "$#" -ge 3 ] || usage
base=${1%/}; shift
keyfile= keypin= profilepin= kernel=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || usage
    case "$1" in
        --key) [ -z "$keyfile$keypin" ] && [ -f "$2" ] || usage; keyfile=$2 ;;
        --key-sha256) [ -z "$keyfile$keypin" ] && valid_digest "$2" || usage; keypin=$2 ;;
        --profile-sha256) [ -z "$profilepin" ] && valid_digest "$2" || usage; profilepin=$2 ;;
        --kernel-version) [ -z "$kernel" ] || usage; case "$2" in ''|*[!0-9A-Za-z._+~-]*) usage;; esac; kernel=$2 ;;
        *) usage ;;
    esac
    shift 2
done
[ -n "$keyfile$keypin" ] || usage
# Refuse credentials, control characters, fragments and configuration directives.
case "$base/" in *[!A-Za-z0-9:/._~-]*|*/../*|*/./*) fail 'Use an HTTPS repository URL without credentials or a persistent file:///directory.';; esac
case "$base" in
    https://*) host=${base#https://}; host=${host%%/*}; [ -n "$host" ] || usage ;;
    file:///*) real=$(readlink -f "${base#file://}") && [ -d "$real" ] || fail 'Local repository directory is missing.'
        case "$real/" in /tmp/*|/run/*|/proc/*|/sys/*|/dev/*) fail 'Choose a persistent directory for the repository.';; esac ;;
    *) usage ;;
esac
[ "$(id -u)" = 0 ] || fail 'Run as the local router administrator.'
[ -r /etc/openwrt_release ] || fail 'OpenWrt release information is missing.'
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = mediatek/filogic ] && [ "${DISTRIB_ARCH:-}" = aarch64_cortex-a53 ] ||
    fail 'NX Connect requires mediatek/filogic (aarch64_cortex-a53).'
release=${DISTRIB_RELEASE:-}
case "${release##*.}" in ''|*[!0-9]*) fail 'Unsupported OpenWrt release.';; esac
case "${release%.*}" in
    24.10) manager=opkg; remote_key=nx-packages.pub; config=/etc/opkg/nx-connect.conf ;;
    25.12) manager=apk; remote_key=nx-local-apk.pem; config=/etc/apk/repositories.d/nx-connect.list ;;
    *) fail "Unsupported OpenWrt release: $release" ;;
esac
command -v "$manager" >/dev/null || fail "Could not find $manager."
if [ -n "$kernel" ]; then
    if [ "$manager" = opkg ]; then
        [ "$(opkg status kernel | sed -n 's/^Version: //p')" = "$kernel" ] || fail "Kernel ABI mismatch: expected $kernel."
    else
        apk info --installed "kernel=$kernel" >/dev/null || fail "Kernel ABI mismatch: expected $kernel."
    fi
fi
[ ! -e /etc/config/nx_controller ] && [ ! -x /usr/sbin/nx-controller ] ||
    fail 'Use the client router, not the BPI controller.'
for path in /etc/nx-discovery/profile.json /etc/nx-enrollment/profile.json; do
    [ ! -e "$path" ] || fail 'This router already uses an NX firmware profile or a device invitation.'
done
state=/etc/nx-agent/standalone.sha256
if [ ! -f "$state" ]; then
    for path in /etc/nx-agent/registration.state /etc/nx-agent/registration.poll /etc/nx-agent/registration.token /etc/nx-wireguard/plan.json; do
        [ ! -e "$path" ] || fail 'An existing NX registration needs administrator review.'
    done
    for setting in nx_agent.main.enabled nx_wireguard.main.enabled nx_wireguard.main.jobs_enabled; do
        case "$(uci -q get "$setting" || :)" in ''|0) ;; *) fail 'NX is already enabled.';; esac
    done
    [ -z "$(uci -q get nx_agent.main.controller_url || :)" ] || fail 'An NX controller is already configured.'
    if ip link show dev nxsvc >/dev/null 2>&1; then fail 'An existing tunnel already uses nxsvc.'; fi
fi

mkdir -p /var/lock
exec 8>/var/lock/nx-connect-feed.lock
flock -n 8 || fail 'Another NX Connect repository installation is running.'
tmp=$(mktemp -d /tmp/nx-connect-feed.XXXXXXXX)
key_created=0; config_created=0; keep=0
cleanup() {
    if [ "$keep" = 0 ]; then
        if [ "$config_created" = 1 ] && cmp -s "$config" "$tmp/config"; then rm -f "$config"; fi
        if [ "$key_created" = 1 ] && cmp -s "$trusted_key" "$tmp/key"; then rm -f "$trusted_key"; fi
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
begin_transaction() {
    # The personal launcher keeps the new snapshot available for native repair
    # once opkg/apk can have changed the live package database.
    if [ "${NX_FEED_NOTIFY:-}" = fd3 ]; then printf '%s\n' started >&3; fi
    keep=1
}
repo="$base/releases/$release/$DISTRIB_ARCH"
mkdir "$tmp/keys" "$tmp/pkgs"
if [ -n "$keyfile" ]; then
    cp "$keyfile" "$tmp/key"
    keypin=$(digest "$tmp/key")
else
    fetch "$repo/$remote_key" "$tmp/key" || fail 'Could not download the repository public key.'
    [ "$(digest "$tmp/key")" = "$keypin" ] || fail 'Repository public key SHA-256 mismatch.'
fi

if [ "$manager" = opkg ]; then
    keyid=$(usign -F -p "$tmp/key") || fail 'Invalid opkg signing public key.'
    case "$keyid" in ''|*[!0-9a-f]*) fail 'Invalid usign key identifier.';; esac
    [ "${#keyid}" = 16 ] || fail 'Invalid usign key identifier.'
    trusted_key=/etc/opkg/keys/$keyid
    line="src/gz nx_connect $repo"
else
    [ "$(head -n 1 "$tmp/key")" = '-----BEGIN PUBLIC KEY-----' ] &&
        [ "$(tail -n 1 "$tmp/key")" = '-----END PUBLIC KEY-----' ] || fail 'Expected an APK public key.'
    trusted_key=/etc/apk/keys/nx-connect-$(printf '%.16s' "$keypin").pem
    cp "$tmp/key" "$tmp/keys/public.pem"
    case "$repo" in file://*) apk_repo=${repo#file://};; *) apk_repo=$repo;; esac
    line="@nx_connect $apk_repo/packages.adb"
fi
printf '# NX Connect repository\n# key-sha256 %s\n%s\n' "$keypin" "$line" > "$tmp/config"
for path in "$config" "$trusted_key"; do
    [ ! -L "$path" ] || fail "Refusing to replace symlink: $path"
done
if [ -e "$config" ] && ! cmp -s "$tmp/config" "$config"; then fail "Existing repository configuration differs: $config"; fi
if [ -e "$trusted_key" ] && ! cmp -s "$tmp/key" "$trusted_key"; then fail "Existing signing key differs: $trusted_key"; fi
if [ "$manager" = opkg ]; then
    verify_policy=missing
    for path in /etc/opkg.conf /etc/opkg/*.conf; do
        [ -f "$path" ] && [ "$path" != "$config" ] || continue
        if awk '$1 ~ /^src(\/gz)?$/ && $2 == "nx_connect" { found=1 } END { exit !found }' "$path"; then
            fail "Repository name nx_connect already belongs to $path."
        fi
        flag=$(awk '$1 == "option" && $2 == "check_signature" {
            sub(/#.*/, ""); if (NF==2 || $3=="1" || $3=="true") print "yes"; else print "no"
        }' "$path")
        case "$flag" in *no*) fail 'Enable opkg signature checking before adding a persistent feed.';; *yes*) verify_policy=enabled;; esac
    done
    [ "$verify_policy" = enabled ] || fail 'Enable opkg signature checking before adding a persistent feed.'
    # opkg uses the fingerprint as key filename and signs uncompressed Packages.
    fetch "$repo/Packages.gz" "$tmp/Packages.gz" && fetch "$repo/Packages.sig" "$tmp/Packages.sig" ||
        fail 'Could not read the repository index and signature.'
    gzip -dc "$tmp/Packages.gz" > "$tmp/Packages"
    usign -V -p "$tmp/key" -m "$tmp/Packages" -x "$tmp/Packages.sig" || fail 'NX IPK index signature did not verify.'
    awk -v arch="$DISTRIB_ARCH" '
      BEGIN { RS=""; FS="\n" }
      { pkg=file=sum=architecture=""
        for (i=1;i<=NF;i++) {
          if ($i ~ /^Package: /) pkg=substr($i,10)
          if ($i ~ /^Architecture: /) architecture=substr($i,15)
          if ($i ~ /^Filename: /) {file=substr($i,11); sub(/^\.\//,"",file)}
          if ($i ~ /^SHA256sum: /) sum=substr($i,12)
        }
        if (pkg !~ /^(nx-agent|nx-bpi-connect|nx-wireguard-openwrt)$/ || seen[pkg]++ ||
            architecture != arch || length(sum)!=64 || sum !~ /^[0-9a-f]+$/ ||
            file !~ ("^" pkg "_[A-Za-z0-9~.+_-]+_" arch "\\.ipk$")) exit 1
        print pkg, sum, file
      }
      END { if (NR!=3) exit 1 }' "$tmp/Packages" > "$tmp/files" || fail 'Unexpected signed NX IPK index.'
    while read -r name sum filename; do
        fetch "$repo/$filename" "$tmp/pkgs/$filename" || fail "Could not read $name."
        [ "$(digest "$tmp/pkgs/$filename")" = "$sum" ] || fail "NX package checksum mismatch: $name."
        if [ "$name" = nx-bpi-connect ]; then
            tar -xzOf "$tmp/pkgs/$filename" ./data.tar.gz > "$tmp/data.tar.gz"
            tar -xzOf "$tmp/data.tar.gz" ./usr/share/nx-bpi-connect/profile.json > "$tmp/profile"
        fi
    done < "$tmp/files"
else
    # Keep configured system feeds for dependencies. Resolve the three NX packages
    # from one authenticated local snapshot throughout this installation.
    : > "$tmp/transaction-repos"
    for path in /etc/apk/repositories /etc/apk/repositories.d/*.list /lib/apk/repositories.d/*.list; do
        [ -f "$path" ] && [ "$path" != "$config" ] || continue
        case "$path" in /lib/apk/repositories.d/*) [ ! -e "/etc/apk/repositories.d/${path##*/}" ] || continue;; esac
        if awk '$1 == "@nx_connect" || ($1 ~ /^(ndx|v2|v3)$/ && $2 == "@nx_connect") { found=1 } END { exit !found }' "$path"; then
            fail "Repository tag @nx_connect already belongs to $path."
        fi
        cat "$path" >> "$tmp/transaction-repos"
        printf '\n' >> "$tmp/transaction-repos"
    done
    fetch "$repo/packages.adb" "$tmp/pkgs/packages.adb" || fail 'Could not download the NX APK index.'
    apk --no-network --keys-dir "$tmp/keys" verify "$tmp/pkgs/packages.adb" || fail 'NX APK index signature did not verify.'
    printf '%s\n' "$tmp/pkgs/packages.adb" > "$tmp/repos"
    printf '@nx_connect %s\n' "$tmp/pkgs/packages.adb" >> "$tmp/transaction-repos"
    mkdir -p "$tmp/db/etc/apk" "$tmp/db/lib/apk/db" "$tmp/db/var/cache/apk" "$tmp/payload"
    : > "$tmp/db/etc/apk/world"
    : > "$tmp/db/lib/apk/db/installed"
    for name in nx-agent nx-wireguard-openwrt nx-bpi-connect; do
        base_name=$(apk --root "$tmp/db" --arch "$DISTRIB_ARCH" --no-network --keys-dir "$tmp/keys" \
            --repositories-file "$tmp/repos" search -x "$name")
        case "$base_name" in "$name"-[0-9]*) ;; *) fail "Cannot resolve $name from the signed NX APK index.";; esac
        case "$base_name" in *[!A-Za-z0-9._+~-]*) fail "Invalid filename for $name.";; esac
        fetch "$repo/$base_name.apk" "$tmp/pkgs/$base_name.apk" || fail "Could not read $name."
    done
    set -- "$tmp"/pkgs/nx-agent-*.apk "$tmp"/pkgs/nx-wireguard-openwrt-*.apk "$tmp"/pkgs/nx-bpi-connect-*.apk
    [ "$#" -eq 3 ] && [ -f "$1" ] && [ -f "$2" ] && [ -f "$3" ] || fail 'Expected exactly three signed NX APK packages.'
    apk --no-network --keys-dir "$tmp/keys" verify "$@" || fail 'NX APK signature check failed.'
    apk --no-network --keys-dir "$tmp/keys" extract --no-chown --destination "$tmp/payload" "$3"
    cp "$tmp/payload/usr/share/nx-bpi-connect/profile.json" "$tmp/profile"
fi
actual_profile=$(digest "$tmp/profile")
valid_digest "$actual_profile" || fail 'Could not read the NX package profile.'
[ -z "$profilepin" ] || [ "$actual_profile" = "$profilepin" ] || fail 'The feed packages belong to another BPI profile.'
installed=/usr/share/nx-bpi-connect/profile.json
if [ -e "$installed" ]; then
    [ "$(digest "$installed")" = "$actual_profile" ] || fail 'This router already uses a different BPI profile.'
fi
if [ -e "$state" ]; then
    [ "$(cat "$state")" = "$actual_profile" ] || fail 'Another BPI profile owns this enrollment.'
fi

# Install a complete file with an exclusive final name on the same filesystem.
create_file() {
    staged=$(mktemp "$(dirname "$2")/.nx-connect.XXXXXXXX") || return 1
    if cat "$1" > "$staged" && chmod 644 "$staged" && ln "$staged" "$2"; then
        rm -f "$staged"; return 0
    fi
    rm -f "$staged"; return 1
}
mkdir -p "$(dirname "$config")" "$(dirname "$trusted_key")"
if [ ! -e "$trusted_key" ]; then create_file "$tmp/key" "$trusted_key"; key_created=1; fi
if [ ! -e "$config" ]; then create_file "$tmp/config" "$config"; config_created=1; fi
if [ "$manager" = opkg ]; then
    opkg update
    opkg --noaction install "$tmp"/pkgs/*.ipk
    begin_transaction
    opkg install "$tmp"/pkgs/*.ipk 8>&- 3>&-
else
    apk update
    set -- nx-agent@nx_connect nx-wireguard-openwrt@nx_connect nx-bpi-connect@nx_connect
    apk --repositories-file "$tmp/transaction-repos" --simulate add "$@"
    begin_transaction
    apk --repositories-file "$tmp/transaction-repos" add "$@" 8>&- 3>&-
fi
[ -x /usr/sbin/nx-bpi-connect ] && [ -f "$installed" ] && [ "$(digest "$installed")" = "$actual_profile" ] ||
    fail 'NX Connect installation is incomplete. Check the package-manager output and retry.'
[ -f "$state" ] && [ "$(cat "$state")" = "$actual_profile" ] ||
    fail 'NX Connect has not claimed its controller profile. Check the package post-install output.'
printf '%s\n' 'NX Connect установлен. На BPI откройте «NX Controller → Заявки» и подтвердите роутер.'
