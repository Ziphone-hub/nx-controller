import subprocess
import tempfile
import unittest
from pathlib import Path


INIT = (
    Path(__file__).resolve().parents[1]
    / "engine/bpi-r4-pro-8x-buildkit/package/nx-controller/files/etc/init.d/nx-controller"
)

PROCD_FIXTURE = r"""
. "$1"
tmp="$2"
wan_up="$3"
address="$4"
recover="$5"
NX_WIREGUARD_ACTIVE_PLAN="$tmp/runtime.json"
NX_ENROLLMENT_FIREWALL=/bin/true

config_load() { :; }
config_get() {
    local mock_value="$4"
    case "$2.$3" in
        main.database) mock_value="$tmp/nx.db" ;;
        jobs.enabled|registration.enabled|main.sync_wireguard_management) mock_value=1 ;;
        jobs.tls_cert|jobs.tls_key|registration.tls_cert|registration.tls_key)
            mock_value="$tmp/tls-fixture" ;;
    esac
    eval "$1=\$mock_value"
}
config_get_bool() { config_get "$@"; }
uci() {
    [ "$*" = '-q get nx_wireguard.main.wan_network' ] &&
        printf '%s\n' fiber
}
ubus() {
    if [ "$*" = '-S call network.interface.fiber status' ]; then
        printf '%s\n' "$wan_up"
    elif [ "$1 $2 $3" = 'call service event' ]; then
        event="$4"
    fi
}
jsonfilter() { cat; }
ip() {
    [ "$*" = '-4 -o address show dev nxsvc' ] && [ -n "$address" ] &&
        printf '19: nxsvc inet %s scope global nxsvc\n' "$address"
}
procd_open_instance() { printf 'instance=%s\n' "$1"; }
procd_set_param() {
    [ "$1" != netdev ] || printf 'bound=%s\n' "$2"
}
procd_append_param() { :; }
procd_close_instance() { :; }
procd_open_trigger() { :; }
procd_add_reload_trigger() { :; }
procd_add_raw_trigger() { raw_event="$1"; reload_arg="$4"; }
procd_add_interface_trigger() { printf 'wan-trigger=%s\n' "$2"; }
procd_close_trigger() { :; }

start_service
result="$?"
service_triggers
if [ "$recover" = yes ]; then
    wan_up=true
    address=10.250.0.1/32
    printf 'active\n' >"$NX_WIREGUARD_ACTIVE_PLAN"
fi
service_started
if [ "$recover" = yes ] &&
   [ "$event" = "{\"type\":\"$raw_event\",\"data\":{}}" ] && [ "$reload_arg" = reload ]; then
    printf 'server-ready-reload\n'
    start_service
fi
exit "$result"
"""


class BPIControllerStartupTest(unittest.TestCase):
    def run_init(self, *, plan=True, wan="true", address="10.250.0.1/32", recover="no", tls=True):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "nx.db").write_text("fixture")
            if tls:
                (root / "tls-fixture").write_text("fixture")
            if plan:
                (root / "runtime.json").write_text("active")
            return subprocess.run(
                ["sh", "-c", PROCD_FIXTURE, "bpi-init-test", str(INIT), work, wan, address, recover],
                text=True,
                capture_output=True,
                check=False,
            )

    def test_defers_until_wan_address_and_active_plan_exist(self):
        for state in ({"plan": False}, {"wan": "false"}, {"address": ""}, {"address": "10.250.0.2/32"}):
            with self.subTest(state=state):
                result = self.run_init(**state)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ["instance=registration", "wan-trigger=fiber"])

    def test_ready_event_reloads_a_deferred_start(self):
        result = self.run_init(plan=False, wan="false", address="", recover="yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "instance=registration", "wan-trigger=fiber", "server-ready-reload",
                "instance=registration", "instance=jobs", "bound=nxsvc", "instance=wireguard_management",
            ],
        )

    def test_reports_a_missing_tls_file_even_while_wan_is_down(self):
        result = self.run_init(wan="false", tls=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("jobs requires readable TLS certificate and key files", result.stderr)
