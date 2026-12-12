#!/bin/sh
# Run on Linux with the OpenWrt UCI CLI. All UCI changes go into a temporary directory.
set -eu
helper="$(cd "$(dirname "$0")/../engine/bpi-r4-pro-8x-buildkit/defaults" && pwd)/nx-bpi-ipv4-only"
export UCI_TEST_BIN="${UCI_TEST_BIN:-$(command -v uci)}"
[ -x "$UCI_TEST_BIN" ]
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export NX_UCI_CONFIG="$work/config" NX_UCI_DELTA="$work/delta"
mkdir "$NX_UCI_CONFIG" "$NX_UCI_DELTA" "$work/bin"
cat > "$work/bin/uci" <<'STUB'
#!/bin/sh
exec "$UCI_TEST_BIN" -c "$NX_UCI_CONFIG" -t "$NX_UCI_DELTA" "$@"
STUB
cat > "$work/bin/cat" <<'STUB'
#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = /tmp/sysinfo/board_name ]; then
    echo bananapi,bpi-r4-pro-8x
else
    exec /bin/cat "$@"
fi
STUB
printf '#!/bin/sh\nexit 0\n' > "$work/bin/sysctl"
chmod 755 "$work/bin/"*
PATH="$work/bin:$PATH"
export PATH
for prefix in auto fd1f:7d17:5dd2::/48; do
    cat > "$NX_UCI_CONFIG/network" <<EOF
config globals 'globals'
    option ula_prefix '$prefix'
    option packet_steering '2'
    option dhcp_default_duid 'auto'
config interface 'lan'
    option proto 'static'
    option ipaddr '192.168.5.1'
    option ip6assign '60'
config interface 'wan'
    option proto 'dhcp'
    option device 'eth1'
config interface 'wan6'
    option proto 'dhcpv6'
config interface 'nxsvc'
    option proto 'wireguard'
EOF
    cat > "$NX_UCI_CONFIG/dhcp" <<'EOF'
config dhcp 'lan'
    option interface 'lan'
    option start '150'
    option ra 'server'
EOF
    uci set network.lan.description=unsaved
    before="$(uci changes network)"
    sh "$helper" --config
    [ "$(uci changes network)" = "$before" ]
    [ "$(uci get network.globals.ula_prefix)" = "$prefix" ]
    uci revert network
    sh "$helper" --config
    if uci -q get network.globals.ula_prefix >/dev/null; then exit 1; fi
    [ "$(uci get network.globals.packet_steering)" = 2 ]
    [ "$(uci get network.globals.dhcp_default_duid)" = auto ]
    [ "$(uci get network.lan.ipaddr)" = 192.168.5.1 ]
    [ "$(uci get network.wan.device)" = eth1 ]
    [ "$(uci get network.wan6.disabled)" = 1 ]
    [ "$(uci get network.nxsvc.proto)" = wireguard ]
    [ "$(uci get dhcp.lan.start)" = 150 ]
    [ "$(uci get dhcp.lan.ra)" = disabled ]
    [ -z "$(uci changes)" ]
    sum="$(sha256sum "$NX_UCI_CONFIG/network" "$NX_UCI_CONFIG/dhcp")"
    sh "$helper" --config
    [ "$(sha256sum "$NX_UCI_CONFIG/network" "$NX_UCI_CONFIG/dhcp")" = "$sum" ]
    [ -z "$(uci changes)" ]
done
echo 'BPI IPv4-only policy passed for automatic and restored ULA, pending changes and repeat boot.'
