#!/usr/bin/env python3
"""Exercise the OpenWrt reconciler and watchdog with simulated WireGuard."""

import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


WRAPPER = Path(__file__).resolve().parents[1] / "files/usr/libexec/nx-wireguard-openwrt"
AGENT = WRAPPER.parents[4] / "nx-agent/files/usr/sbin/nx-agent"
BUSYBOX = shutil.which("busybox")
PRIMARY = "192.0.2.10:51820"
STANDBY = "192.0.2.20:51820"
PLAN = {"role": "client", "listen_port": 0, "job_version": 7,
        "peers": [{"public_key": "fixture", "endpoint": PRIMARY}]}


@unittest.skipUnless(BUSYBOX, "BusyBox is required")
class StandbyTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="nx-standby-")))
        self.runtime = root / "runtime"
        self.persistent = root / "persistent"
        self.persistent.mkdir(mode=0o700)
        self.plan = self.persistent / "plan.json"
        self.plan.write_text(json.dumps(PLAN))
        self.key = self.persistent / "private.key"
        self.key.write_text("key fixture\n")
        self.key.chmod(0o600)
        self.choice = self.persistent / "standby-endpoint"
        self.proof = self.persistent / "primary-proof"
        self.journal = self.persistent / "plan.json.job.json"
        self.board = root / "board"
        self.board.write_text("netis,nx31\n")
        self.uptime = root / "uptime"
        self.kernel = root / "kernel"
        self.calls = root / "calls"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.environment = os.environ | {
            "FIXTURE_PLAN": str(self.plan), "FIXTURE_KEY": str(self.key),
            "FIXTURE_KERNEL": str(self.kernel), "FIXTURE_CALLS": str(self.calls),
            "FIXTURE_STANDBY": STANDBY, "FIXTURE_PRIMARY": PRIMARY,
            "FIXTURE_STANDBY_ENABLED": "1", "FIXTURE_FAIL_PRIMARY": "0",
            "FIXTURE_FAIL_STANDBY": "0", "FIXTURE_PING_RC": "1",
        }
        self.stub("id", "#!/bin/sh\nprintf '0\\n'\n")
        self.stub("init", "#!/bin/sh\n[ \"$1\" = enabled ]\n")
        self.stub("firewall", "#!/bin/sh\nexit 0\n")
        self.stub("sync", "#!/bin/sh\nexit 0\n")
        self.stub("wg", "#!/bin/sh\n[ \"$1\" = pubkey ] || exit 1\nIFS= read -r identity\nprintf 'fixture-%s\\n' \"$identity\"\n")
        self.stub("ping", '''#!/bin/sh
[ "$*" = '-4 -n -c 1 -w 1 -I nxsvc 10.250.0.1' ] || exit 99
printf 'probe\n' >>"$FIXTURE_CALLS"
exit "$FIXTURE_PING_RC"
''')
        self.stub("uci", '''#!/bin/sh
case "$3" in
    nx_wireguard.main.enabled|nx_wireguard.main.jobs_enabled) printf '1\n' ;;
    nx_wireguard.main.plan_file) printf '%s\n' "$FIXTURE_PLAN" ;;
    nx_wireguard.main.key_file) printf '%s\n' "$FIXTURE_KEY" ;;
    nx_wireguard.main.standby_enabled) printf '%s\n' "$FIXTURE_STANDBY_ENABLED" ;;
    nx_wireguard.main.standby_endpoint) printf '%s\n' "$FIXTURE_STANDBY" ;;
    nx_agent.main.enabled) printf '1\n' ;;
    nx_agent.main.controller_url) printf 'https://controller.example.test\n' ;;
    nx_agent.main.wan_device) printf 'eth0\n' ;;
    *) exit 1 ;;
esac
''')
        self.stub("jsonfilter", '''#!/usr/bin/env python3
import json, sys
print(json.loads(sys.argv[2])[sys.argv[4][2:]])
''')
        self.stub("core", '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
mode = sys.argv[1]
if mode == "queue":
    with Path(os.environ["FIXTURE_CALLS"]).open("a") as out:
        out.write("queue\\n")
    sys.exit(0)
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
plan = json.loads(Path(args["-plan"]).read_text())
endpoint = plan["peers"][0]["endpoint"]
kernel = Path(os.environ["FIXTURE_KERNEL"])
if mode == "validate":
    print(json.dumps(plan))
elif mode == "with-endpoint":
    plan["peers"][0]["endpoint"] = args["-endpoint"]
    print(json.dumps(plan))
elif mode == "status":
    sys.exit(0 if kernel.exists() and kernel.read_text() == endpoint else 3)
elif mode == "remove":
    assert kernel.read_text() == endpoint
    kernel.unlink()
elif mode in ("apply", "restore-confirmed"):
    with Path(os.environ["FIXTURE_CALLS"]).open("a") as out:
        out.write(f"{mode} {endpoint}\\n")
    if mode == "apply":
        name = "PRIMARY" if endpoint == os.environ["FIXTURE_PRIMARY"] else "STANDBY"
        if os.environ[f"FIXTURE_FAIL_{name}"] == "1":
            sys.exit(1)
    kernel.write_text(endpoint)
else:
    raise AssertionError(mode)
''')
        network = root / "network.sh"
        network.write_text('''network_flush_cache() { :; }
network_is_up() { [ "${FIXTURE_WAN_UP:-1}" = 1 ]; }
network_get_device() { wan_device=eth0; }
network_get_gateway() { wan_gateway=192.0.2.1; }
''')
        patched = WRAPPER.read_text()
        replacements = {
            "PATH=/usr/sbin:": f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:",
            ". /lib/functions/network.sh": f". {shlex.quote(str(network))}",
            "runtime=/var/run/nx-wireguard": f"runtime={shlex.quote(str(self.runtime))}",
            "standby_selection=/etc/nx-wireguard/standby-endpoint": f"standby_selection={shlex.quote(str(self.choice))}",
            "primary_proof=/etc/nx-wireguard/primary-proof": f"primary_proof={shlex.quote(str(self.proof))}",
            "board_file=/tmp/sysinfo/board_name": f"board_file={shlex.quote(str(self.board))}",
            "uptime_file=/proc/uptime": f"uptime_file={shlex.quote(str(self.uptime))}",
            "core=/usr/sbin/nx-wireguard": f"core={shlex.quote(str(self.bin / 'core'))}",
            "firewall=/usr/libexec/nx-wireguard-firewall": f"firewall={shlex.quote(str(self.bin / 'firewall'))}",
            "/etc/init.d/nx-wireguard enabled": f"{shlex.quote(str(self.bin / 'init'))} enabled",
            '"$plan" in /etc/*|/overlay/*)': f'"$plan" in {shlex.quote(str(self.persistent))}/*)',
            "= 0:700": f"= {os.getuid()}:700", "= 0:600": f"= {os.getuid()}:600",
        }
        for original, replacement in replacements.items():
            patched = patched.replace(original, replacement)
        self.wrapper = root / "nx-wireguard-openwrt"
        self.wrapper.write_text(patched)
        self.assert_ok(self.invoke("start"))

    def stub(self, name, contents):
        path = self.bin / name
        path.write_text(contents)
        path.chmod(0o700)

    def invoke(self, *args, **env):
        return subprocess.run([BUSYBOX, "ash", self.wrapper, *args], env=self.environment | env,
                              capture_output=True, text=True, timeout=10)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)

    def tick(self, uptime, **env):
        suffix = "" if "." in str(uptime) else ".00"
        self.uptime.write_text(f"{uptime}{suffix} 0.00\n")
        return self.invoke("retry", **env)

    def outage(self, **env):
        for t in (10, 70, 130, 190):
            result = self.tick(t, **env)
            if t < 190:
                self.assert_ok(result)
        return result

    def reboot(self, **env):
        if self.runtime.exists():
            shutil.rmtree(self.runtime)
        self.kernel.unlink(missing_ok=True)
        self.uptime.write_text("1.01 0.00\n")
        return self.invoke("start", **env)

    def test_waits_exactly_180_monotonic_seconds(self):
        for t in (10.01, 70.01, 130.01, 190):
            self.assert_ok(self.tick(t))
            self.assertFalse(self.choice.exists())
            self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assert_ok(self.tick(190.01))
        self.assertEqual(self.choice.read_text(), STANDBY + "\n")
        self.assertEqual(self.kernel.read_text(), STANDBY)
        self.assertEqual(json.loads(self.plan.read_text()), PLAN)
        self.assertEqual(self.key.read_text(), "key fixture\n")

    def test_healthy_probe_resets_outage_and_disabled_default_never_switches(self):
        for t in (10, 70, 130):
            self.assert_ok(self.tick(t))
        self.assert_ok(self.tick(189, FIXTURE_PING_RC="0"))
        for t in (190, 250, 310):
            self.assert_ok(self.tick(t))
        self.assertFalse(self.choice.exists())
        self.assert_ok(self.tick(370, FIXTURE_STANDBY_ENABLED="0"))
        self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assertFalse((self.runtime / "standby-window").exists())

    def test_job_journal_and_service_lock_break_observations(self):
        self.assert_ok(self.tick(10))
        self.assert_ok(self.tick(70))
        self.journal.touch()
        self.assert_ok(self.tick(130))
        self.assertFalse((self.runtime / "standby-window").exists())
        self.journal.unlink()
        self.assert_ok(self.tick(190))
        fd = os.open(self.runtime, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assert_ok(self.tick(250))
        finally:
            os.close(fd)
        self.assert_ok(self.tick(310))
        self.assertFalse(self.choice.exists())
        self.assertEqual((self.runtime / "standby-window").read_text(), "31000 31000\n")

    def test_failed_standby_restores_confirmed_primary_even_during_outage(self):
        result = self.outage(FIXTURE_FAIL_STANDBY="1", FIXTURE_FAIL_PRIMARY="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("previous configuration restored", result.stderr)
        self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assertFalse(self.choice.exists())
        self.assertIn(f"restore-confirmed {PRIMARY}", self.calls.read_text())

    def test_selected_standby_survives_reboot_and_manual_return_is_verified(self):
        self.assert_ok(self.outage())
        self.assert_ok(self.invoke("jobs", "fixture-mac", "fixture-key", "fixture-address"))
        self.assertNotIn("queue", self.calls.read_text())
        self.assert_ok(self.reboot())
        self.assertEqual(self.kernel.read_text(), STANDBY)
        self.assert_ok(self.tick(20, FIXTURE_PING_RC="0"))
        self.assertEqual(self.kernel.read_text(), STANDBY)
        result = self.invoke("return-primary", FIXTURE_FAIL_PRIMARY="1", FIXTURE_FAIL_STANDBY="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.kernel.read_text(), STANDBY)
        self.assertTrue(self.choice.is_file())
        self.assert_ok(self.invoke("return-primary"))
        self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assertFalse(self.choice.exists())
        self.assertEqual(json.loads(self.plan.read_text()), PLAN)

    def test_cold_boot_proof_arms_watchdog_on_the_previously_confirmed_primary(self):
        proof = self.proof.read_text()
        self.assertRegex(proof, r"^[0-9a-f]{64}\n$")
        self.assertEqual(self.proof.stat().st_mode & 0o777, 0o600)
        self.assert_ok(self.reboot(FIXTURE_FAIL_PRIMARY="1"))
        self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assertEqual((self.runtime / "standby-window").read_text(), "101 101\n")
        for t in (61.01, 121.01, 181):
            self.assert_ok(self.tick(t, FIXTURE_FAIL_PRIMARY="1"))
            self.assertFalse(self.choice.exists())
        self.assert_ok(self.tick(181.01, FIXTURE_FAIL_PRIMARY="1"))
        self.assertEqual(self.kernel.read_text(), STANDBY)
        self.assertEqual(self.choice.read_text(), STANDBY + "\n")
        self.assertEqual(self.proof.read_text(), proof)
        self.assertEqual(json.loads(self.plan.read_text()), PLAN)

    def test_watchdog_can_arm_if_wan_comes_up_after_the_boot_hook(self):
        self.assert_ok(self.reboot(FIXTURE_FAIL_PRIMARY="1", FIXTURE_WAN_UP="0"))
        self.assertFalse(self.kernel.exists())
        self.assertFalse((self.runtime / "standby-window").exists())
        for t in (61.01, 121.01, 181.01):
            self.assert_ok(self.tick(t, FIXTURE_FAIL_PRIMARY="1"))
            self.assertEqual(self.kernel.read_text(), PRIMARY)
            self.assertFalse(self.choice.exists())
        self.assert_ok(self.tick(241.01, FIXTURE_FAIL_PRIMARY="1"))
        self.assertEqual(self.kernel.read_text(), STANDBY)

    def test_cold_boot_without_exact_proof_or_with_job_journal_fails_closed(self):
        proof = self.proof.read_text()
        key = self.key.read_text()
        plan = self.plan.read_text()
        for scenario in ("unproven", "different plan", "different key", "unsafe proof", "journal", "disabled"):
            with self.subTest(scenario=scenario):
                self.proof.unlink(missing_ok=True)
                self.proof.write_text(proof)
                self.proof.chmod(0o600)
                self.key.write_text(key)
                self.plan.write_text(plan)
                self.journal.unlink(missing_ok=True)
                if scenario == "unproven":
                    self.proof.unlink()
                elif scenario == "different plan":
                    self.plan.write_text(json.dumps(PLAN | {"job_version": 8}))
                elif scenario == "different key":
                    self.key.write_text("another identity\n")
                elif scenario == "unsafe proof":
                    saved = self.proof.with_suffix(".saved")
                    self.proof.rename(saved)
                    self.proof.symlink_to(saved)
                elif scenario == "journal":
                    self.journal.touch()
                before = self.calls.read_text().count("restore-confirmed")
                boot = self.reboot(FIXTURE_FAIL_PRIMARY="1",
                                   FIXTURE_STANDBY_ENABLED="0" if scenario == "disabled" else "1")
                self.assertNotEqual(boot.returncode, 0, boot.stderr)
                self.assertFalse(self.kernel.exists())
                self.assertFalse(self.choice.exists())
                self.assertFalse((self.runtime / "standby-window").exists())
                self.assertEqual(self.calls.read_text().count("restore-confirmed"), before)

    def test_healthy_probe_after_cold_restore_clears_outage_without_rewriting_proof(self):
        modified = self.proof.stat().st_mtime_ns
        self.assert_ok(self.reboot(FIXTURE_FAIL_PRIMARY="1"))
        self.assert_ok(self.tick(61.01))
        self.assert_ok(self.tick(121.01, FIXTURE_PING_RC="0"))
        self.assertFalse((self.runtime / "standby-window").exists())
        self.assertEqual(self.proof.stat().st_mtime_ns, modified)
        self.assert_ok(self.tick(181.01))
        self.assertEqual(self.kernel.read_text(), PRIMARY)
        self.assertFalse(self.choice.exists())

    def test_registered_nx_agent_tick_dispatches_only_with_primary_selected(self):
        root = self.wrapper.parent
        agent_state = root / "agent-state"
        agent_state.mkdir(mode=0o700)
        mac_root = root / "network-devices"
        (mac_root / "eth0").mkdir(parents=True)
        mac = "02:00:00:00:00:01"
        (mac_root / "eth0/address").write_text(mac + "\n")
        registration = agent_state / "registration.state"
        registration.write_text("\n".join(("registered", "https://controller.example.test",
                                           "eth0", mac, "fixture", "10.250.0.2", "", "")) + "\n")
        registration.chmod(0o600)
        identity = agent_state / "wireguard.key"
        identity.write_bytes(self.key.read_bytes())
        identity.chmod(0o600)
        self.stub("wg", "#!/bin/sh\n[ \"$1\" = pubkey ] || exit 1\nprintf 'fixture\\n'\n")
        bridge = self.bin / "jobs-bridge"
        self.stub(bridge.name, f"#!/bin/sh\nexec {shlex.quote(BUSYBOX)} ash {shlex.quote(str(self.wrapper))} \"$@\"\n")
        script = AGENT.read_text()
        for original, replacement in {
            "PATH=/usr/sbin:": f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:",
            "state_dir=/etc/nx-agent": f"state_dir={shlex.quote(str(agent_state))}",
            "run_dir=/var/run/nx-agent": f"run_dir={shlex.quote(str(root / 'agent-runtime'))}",
            "/sys/class/net/": f"{mac_root}/",
            "/proc/uptime": str(self.uptime),
            "/usr/libexec/nx-wireguard-openwrt": str(bridge),
            "= 0:700": f"= {os.getuid()}:700", "= 0:600": f"= {os.getuid()}:600",
        }.items():
            script = script.replace(original, replacement)
        agent = root / "nx-agent"
        agent.write_text(script)
        self.uptime.write_text("1.00 0.00\n")

        def tick_agent():
            result = subprocess.run([BUSYBOX, "ash", agent, "tick"], env=self.environment,
                                    capture_output=True, text=True, timeout=10)
            self.assert_ok(result)
            return self.calls.read_text().splitlines().count("queue")

        self.assertEqual(tick_agent(), 1)
        self.assert_ok(self.outage())
        self.assertEqual(tick_agent(), 1)
        self.assert_ok(self.invoke("return-primary"))
        self.assertEqual(tick_agent(), 2)


if __name__ == "__main__":
    unittest.main()
