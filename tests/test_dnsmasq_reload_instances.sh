#!/bin/sh
# Exercise the deployed shell helper with a fixture ubus response and proc entries.
# No signal is sent to any operating-system process.
set -eu
command -v jsonfilter >/dev/null
helper="$(cd "$(dirname "$0")/../engine/netis-nx31-buildkit/overlay/usr/lib/openwrt-builder" && pwd)/dnsmasq-reload"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export NX_DNS_TEST="$work"
mkdir "$work/bin" "$work/proc"
cat > "$work/bin/ubus" <<'STUB'
#!/bin/sh
[ "$1 $2 $3" = 'call service list' ] && cat "$NX_DNS_TEST/services"
STUB
cat > "$work/bin/pidof" <<'STUB'
#!/bin/sh
[ "$1" = dnsmasq ] && echo '1 301 402 303 404 405'
STUB
chmod +x "$work/bin/"*
PATH="$work/bin:$PATH"
export PATH
cat > "$work/services" <<'JSON'
{"dnsmasq":{"instances":{"home":{"pid":301},"guest":{"pid":302},"starting":{"pid":303},"other":{"pid":304},"stopped":{"running":false}}}}
JSON
for entry in '301 dnsmasq 1 1' '302 ujail 1 0' '402 dnsmasq 302 1' '303 dnsmasq 1 0' '304 unrelated 1 0' '404 dnsmasq 304 1' '405 dnsmasq 9999 1'; do
    set -- $entry
    mkdir "$work/proc/$1"
    ln -s "/usr/sbin/$2" "$work/proc/$1/exe"
    printf 'PPid:\t%s\nSigCgt:\t000000000000000%s\n' "$3" "$4" > "$work/proc/$1/status"
done
{
    echo 'kill() { [ "$1" = -HUP ] && printf "%s\n" "$2" >> "$NX_DNS_TEST/signals"; }'
    sed 's|/proc/|$NX_DNS_TEST/proc/|g' "$helper"
} > "$work/reload"
run() { : > "$work/signals"; sh "$work/reload" "$@"; }
run; [ "$(cat "$work/signals")" = "$(printf '301\n402')" ]
run guest; [ "$(cat "$work/signals")" = 402 ]
run home; [ "$(cat "$work/signals")" = 301 ]
for name in starting stopped other absent; do run "$name"; [ ! -s "$work/signals" ]; done
echo 'dnsmasq reload passed for direct, jailed, starting, stopped, unrelated and named instances.'
