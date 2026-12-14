#!/usr/bin/env python3
"""Exercise automatic enrollment under OpenWrt's shell."""

import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest


FILES = Path(__file__).resolve().parents[1] / "files"
BUSYBOX = shutil.which("busybox")
MAC = "02:00:00:00:00:01"
KEY = "A" * 42 + "E="
PUBLIC_KEY = "B" * 42 + "E="
TOKEN = "B" * 42 + "A"
CA = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
VERIFICATION_CODE = "ABCD123456789DEF"


@unittest.skipUnless(BUSYBOX, "BusyBox is required")
class FirstBootEnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="nx-firstboot-")))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state = self.root / "state"
        self.run_dir = self.root / "run"
        self.active = self.root / "active"
        self.plan = self.root / "wireguard" / "plan.json"
        self.jobs_ca = self.plan.with_name("jobs-ca.pem")
        self.profile = self.root / "profile" / "profile.json"
        self.profile.parent.mkdir(0o700)
        self.discovery = self.root / "discovery" / "profile.json"
        self.addon_profile = self.root / "addon" / "profile.json"
        self.profile.write_text(json.dumps({
            "version": 1,
            "wan_mac": MAC,
            "controller_url": "https://controller.example.test:8446",
            "endpoint": "198.51.100.10:51820",
            "server_key": PUBLIC_KEY,
            "wireguard_key": KEY,
            "token": TOKEN,
            "ca_pem": CA,
            "expires_at": "2026-12-08T11:00:00Z",
        }))
        self.profile.chmod(0o600)
        (self.root / "board").write_text("netis,nx31\n")
        (self.root / "mac").write_text(MAC + "\n")
        for device in ("eth1", "wan.35"):
            directory = self.root / "net" / device
            directory.mkdir(parents=True)
            (directory / "address").symlink_to(self.root / "mac")
        (self.root / "target").write_text("mediatek/filogic")
        self.stub("ubus", '''
            if args == ["call", "system", "board"]:
                print(json.dumps({"release": {"target": (root / "target").read_text()}}))
            elif args == ["call", "network.interface.wan", "status"] and not (root / "no-wan").exists():
                print('{"device":"wan.35","l3_device":"pppoe-wan"}')
            else:
                sys.exit(1)
        ''')
        self.stub("ip", '''
            assert args == ["link", "show", "dev", "nxsvc"]
            sys.exit(0 if (root / "nxsvc-present").exists() else 1)
        ''')
        self.config = self.root / "nx_agent"
        self.config.write_text(json.dumps({"enabled": "0", "controller_url": "", "wan_device": ""}))
        (self.root / "nx_wireguard").write_text(json.dumps({
            "enabled": "0", "jobs_enabled": "0", "plan_file": str(self.plan),
            "job_ca_file": str(self.jobs_ca), "key_file": "", "wan_network": "wan",
        }))
        self.stub("id", 'print(0)')
        self.stub("stat", '''
            path = pathlib.Path(sys.argv[-1])
            value = path.stat()
            print({"%u:%a": f"0:{value.st_mode & 0o777:o}",
                   "%s": value.st_size}[sys.argv[2]])
        ''')
        self.stub("wg", f'''
            assert args == ["pubkey"] and sys.stdin.read().strip() == {KEY!r}
            print({PUBLIC_KEY!r})
        ''')
        self.stub("uci", '''
            direction = root
            while args and args[0].startswith("-"):
                option = args.pop(0)
                if option in {"-c", "-C", "-t"}:
                    value = args.pop(0)
                    if option == "-c":
                        direction = pathlib.Path(value)

            def setting(name, value=None, write=False):
                package, _, item = (name.split(".") + [""])[:3]
                path = direction / package
                data = json.loads(path.read_text())
                if write:
                    data[item] = value
                    path.write_text(json.dumps(data))
                elif item:
                    print(data[item])

            action, *operands = args
            if action == "get":
                setting(operands[0])
            elif action == "set":
                name, value = operands[0].split("=", 1)
                setting(name, value, write=True)
            elif action == "batch":
                for line in sys.stdin:
                    if line.startswith("set "):
                        name, value = line[4:].rstrip().split("=")
                        setting(name, value.strip("'"), write=True)
            elif action not in {"changes", "commit"}:
                sys.exit(1)
        ''')
        self.stub("jsonfilter", '''
            data = (pathlib.Path(args[1]).read_text() if args[0] == "-i" else
                    sys.stdin.read() if args[0] == "-e" else args[1])
            name = args[-1][2:]
            if args[0] == "-i":
                with (root / "fields").open("a") as out:
                    print(name, file=out)
            value = json.loads(data)
            for key in name.split("."):
                value = value.get(key)
            if value is not None:
                print(value)
        ''')
        self.stub("nx-wireguard", f'''
            command, *args = args
            options = {{args[i][1:]: args[i + 1] for i in range(len(args) - 1)
                        if args[i].startswith("-") and not args[i + 1].startswith("-")}}
            if command == "plan-client":
                assert "-allow-management" in args
                assert options["endpoint"] == "198.51.100.10:51820"
                assert options["server-key"] == {PUBLIC_KEY!r}
                assert options["job-port"] == "8444"
                print(json.dumps({{"address": options["address"], "endpoint": options["endpoint"]}}))
            else:
                assert command == "validate"
                assert pathlib.Path(options["key-file"]).read_text().strip() == {KEY!r}
                assert json.loads(pathlib.Path(options["plan"]).read_text())["address"] == "10.250.0.3"
        ''')
        self.stub("registration-client", f'''
            action, *args = args
            options = dict(zip(args[::2], args[1::2]))
            assert options["-url"] == "https://controller.example.test:8446"
            assert pathlib.Path(options["-ca-file"]).read_text() == {CA!r}
            with (root / "requests").open("a") as out:
                print(action, file=out)
            if action == "register":
                assert options["-mac"] == {MAC!r}
                assert pathlib.Path(options["-key-file"]).read_text().strip() == {KEY!r}
                assert pathlib.Path(options["-token-file"]).stat().st_mode & 0o777 == 0o600
                assert pathlib.Path(options["-token-file"]).read_text().strip() == {TOKEN!r}
                if (root / "lose-response").exists():
                    pathlib.Path(options["-poll-file"]).write_text("fixture polling token" + chr(10))
                    sys.exit(1)
            elif action == "status":
                assert pathlib.Path(options["-poll-file"]).read_text() == "fixture polling token" + chr(10)
            else:
                sys.exit(1)
            print('{{"status":"registered","address":"10.250.0.3"}}')
        ''')
        self.stub("wg-service", '''
            assert args in [["enable"], ["reload"], ["status"], ["stop"], ["start"]]
            with (root / "activation").open("a") as out:
                print(args[0], file=out)
            if args == ["reload"]:
                if (root / "no-wan").exists():
                    sys.exit(1)
                active = root / "active"
                active.mkdir(mode=0o700, exist_ok=True)
                plan = active / "plan.json"
                plan.write_bytes((root / "wireguard" / "plan.json").read_bytes())
                plan.chmod(0o600)
        ''')
        self.stub("wg-jobs", f'''
            assert args == ["jobs", {MAC!r}, {PUBLIC_KEY!r}, "10.250.0.3"]
            with (root / "job-polls").open("a") as out:
                print("jobs", file=out)
        ''')
        self.agent = self.root / "nx-agent"
        source = (FILES / "usr/sbin/nx-agent").read_text()
        settings = {
            "state_dir": self.state,
            "run_dir": self.run_dir,
            "luci_active_dir": self.active,
            "config_file": self.config,
            "registration_client": self.bin / "registration-client",
            "enrollment_profile": self.profile,
            "discovery_profile": self.discovery,
            "standalone_profile": self.addon_profile,
            "standalone_control": FILES.parent.parent / "nx-bpi-connect/files/nx-bpi-connect-control",
            "enrollment_helper": FILES / "usr/libexec/nx-agent-enroll",
            "enrollment_board": self.root / "board",
            "enrollment_wan_mac": self.root / "mac",
            "enrollment_plan": self.plan,
            "enrollment_jobs_ca": self.jobs_ca,
            "enrollment_core": self.bin / "nx-wireguard",
            "enrollment_service": self.bin / "wg-service",
        }
        source = source.replace("PATH=/usr/sbin:", f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:")
        source = source.replace('"/sys/class/net/$device/address"', f'"{self.root}/net/$device/address"')
        source = source.replace("/usr/libexec/nx-wireguard-openwrt", shlex.quote(str(self.bin / "wg-jobs")))
        for line in source.splitlines():
            name = line.partition("=")[0]
            if name in settings:
                source = source.replace(line, f"{name}={shlex.quote(str(settings[name]))}", 1)
        self.agent.write_text(source)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f"#!{sys.executable}\nimport json, os, pathlib, sys\n"
                        "root = pathlib.Path(os.environ['FIXTURE'])\nargs = sys.argv[1:]\n"
                        + textwrap.dedent(body) + "\n")
        path.chmod(0o700)

    def run_agent(self, command):
        run = subprocess.run([BUSYBOX, "ash", self.agent, command], text=True,
                             env=os.environ | {"FIXTURE": str(self.root)}, capture_output=True, timeout=18)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(TOKEN, run.stdout + run.stderr)
        self.assertNotIn(KEY, run.stdout + run.stderr)
        return run.stdout

    def assert_enrolled(self):
        status = json.loads(self.run_agent("status"))
        self.assertEqual((status["registration"], status["address"]), ("registered", "10.250.0.3"))
        self.assertEqual((self.state / "wireguard.key").read_text(), KEY + "\n")
        self.assertEqual(self.jobs_ca.read_text(), CA)
        self.assertEqual(stat.S_IMODE(self.plan.stat().st_mode), 0o600)
        self.assertFalse(self.profile.exists())
        self.assertFalse((self.state / "registration.token").exists())
        self.assertFalse((self.state / "enrollment.sha256").exists())
        self.assertEqual(list(self.run_dir.glob(".enrollment-token.*")), [])

    def test_registers_and_sets_up_the_tunnel(self):
        self.run_agent("tick")
        self.assert_enrolled()
        self.run_agent("tick")
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["register"])

    def test_recovers_a_lost_reply_without_registering_again(self):
        (self.root / "lose-response").touch()
        self.run_agent("tick")
        status = json.loads(self.run_agent("status"))
        self.assertEqual(status["registration_error"], "controller_unavailable")
        self.assertFalse(self.plan.exists())
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        self.assert_enrolled()
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["register", "status"])

    def test_retries_tunnel_start_with_registered_identity(self):
        blocker = self.root / "no-wan"
        blocker.touch()
        self.run_agent("tick")
        self.assertTrue(self.profile.exists())
        self.assertTrue(self.plan.exists())
        blocker.unlink()
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        self.assert_enrolled()
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["register"])

    def test_wrong_mac_does_not_read_the_credentials(self):
        (self.root / "mac").write_text("02:00:00:00:00:03\n")
        self.run_agent("tick")
        self.assertEqual((self.root / "fields").read_text().splitlines(), ["version", "wan_mac"])
        self.assertFalse((self.state / "wireguard.key").exists())
        self.assertFalse((self.root / "requests").exists())

    def test_existing_identity_remains_in_control(self):
        self.state.mkdir(0o700)
        existing_key = self.state / "wireguard.key"
        existing_key.write_text("existing key\n")
        existing_key.chmod(0o600)
        self.run_agent("tick")
        self.assertEqual(existing_key.read_text(), "existing key\n")
        self.assertFalse((self.root / "requests").exists())
        self.assertTrue(self.profile.exists())

    def test_generic_image_remains_unconfigured(self):
        self.profile.unlink()
        self.run_agent("tick")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.run_dir.exists())

    def install_discovery_fixture(self):
        self.profile.unlink()
        self.discovery.parent.mkdir(0o755)
        self.discovery.write_text(json.dumps({
            "version": 1,
            "controller_url": "https://controller.example.test:8446",
            "endpoint": "198.51.100.10:51820",
            "server_key": PUBLIC_KEY,
            "ca_pem": CA,
        }))
        self.discovery.chmod(0o644)
        self.stub("wg", f'''
            if args == ["genkey"]:
                print({KEY!r})
            else:
                assert args == ["pubkey"] and sys.stdin.read().strip() == {KEY!r}
                print({PUBLIC_KEY!r})
        ''')
        self.stub("registration-client", f'''
            action, *args = args
            options = dict(zip(args[::2], args[1::2]))
            if action == "luci-tls":
                assert set(options) == {{"-plan", "-key-file", "-ca-file", "-mac", "-public-key", "-address"}}
                assert options["-mac"] == {MAC!r} and options["-public-key"] == {PUBLIC_KEY!r}
                assert options["-address"] == "10.250.0.3"
                assert pathlib.Path(options["-plan"]) == root / "active" / "plan.json"
                assert pathlib.Path(options["-ca-file"]).read_text() == {CA!r}
                assert (root / "activation").read_text().splitlines()[-1] == "status"
                with (root / "luci-requests").open("a") as out:
                    print(action, file=out)
                sys.exit(int((root / "luci-unavailable").exists()))
            assert options["-url"] == "https://controller.example.test:8446"
            assert "-token-file" not in options
            assert pathlib.Path(options["-ca-file"]).read_text() == {CA!r}
            assert pathlib.Path(options["-key-file"]).read_text().strip() == {KEY!r}
            poll = pathlib.Path(options["-poll-file"])
            with (root / "requests").open("a") as out:
                print(action, file=out)
            if action == "discover":
                assert options["-mac"] == {MAC!r}
                poll.write_text("fixture discovery polling token")
                if (root / "lose-response").exists():
                    sys.exit(1)
            else:
                assert action == "discovery-status"
                assert poll.read_text() == "fixture discovery polling token"
                if (root / "approved").exists():
                    print('{{"status":"registered","address":"10.250.0.3"}}')
                    sys.exit(0)
            print(json.dumps({{"status": "pending", "request_id": "a" * 32,
                              "expires_at": "2026-12-09T11:00:00Z",
                              "verification_code": {VERIFICATION_CODE!r}}}))
        ''')

    def test_discovery_activates_only_after_approval(self):
        self.install_discovery_fixture()
        status = json.loads(self.run_agent("status"))
        self.assertEqual(status["registration"], "discovering")
        self.assertTrue(status["discovery"])
        self.assertEqual(status["identity"], "missing")
        self.assertFalse((self.root / "requests").exists())
        self.run_agent("tick")
        status = json.loads(self.run_agent("status"))
        self.assertEqual(status["registration"], "pending")
        self.assertEqual(status["verification_code"], VERIFICATION_CODE)
        self.assertTrue(status["discovery"])
        self.assertFalse(status["token_configured"])
        self.assertFalse(self.plan.exists())
        self.assertFalse((self.root / "activation").exists())
        self.assertFalse((self.root / "luci-requests").exists())

        (self.root / "approved").touch()
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        self.assert_enrolled()
        self.assertTrue(json.loads(self.run_agent("status"))["discovery"])
        self.assertTrue(self.discovery.exists())
        self.assertFalse((self.state / "discovery.sha256").exists())
        self.run_agent("tick")
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["discover", "discovery-status"])
        self.assertEqual((self.root / "luci-requests").read_text().splitlines(), ["luci-tls"])

    def install_addon(self):
        self.install_discovery_fixture()
        self.addon_profile.parent.mkdir(0o755)
        self.discovery.rename(self.addon_profile)
        (self.root / "board").write_text("example,filogic-board\n")

    def test_addon_no_wan_then_discovery_local_disconnect_and_resume(self):
        self.install_addon()
        (self.root / "no-wan").touch()
        self.run_agent("standalone-claim")
        self.run_agent("tick")
        self.assertFalse((self.root / "requests").exists())
        self.run_agent("standalone-pause")  # Offline opt-out survives later ticks.
        self.assertEqual(json.loads(self.run_agent("status"))["registration"], "disabled")
        (self.root / "no-wan").unlink()
        self.run_agent("tick")
        self.assertFalse((self.root / "requests").exists())
        self.run_agent("standalone-resume")
        self.run_agent("tick")
        self.assertEqual(json.loads(self.run_agent("status"))["registration"], "pending")
        self.assertFalse(self.plan.exists())
        self.run_agent("standalone-claim")  # Package upgrade while approval is pending.
        (self.root / "approved").touch()
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        self.assert_enrolled()
        self.assertFalse((self.root / "luci-requests").exists())
        identity = (self.state / "wireguard.key").read_bytes()
        plan = self.plan.read_bytes()
        self.run_agent("standalone-pause")
        self.assertEqual(json.loads((self.root / "nx_wireguard").read_text())["enabled"], "0")
        self.assertEqual((self.root / "activation").read_text().splitlines()[-1], "stop")
        self.run_agent("standalone-claim")
        self.run_agent("tick")
        self.assertFalse((self.root / "job-polls").exists())
        self.run_agent("standalone-resume")
        self.run_agent("tick")
        self.assertEqual(json.loads((self.root / "nx_wireguard").read_text())["enabled"], "1")
        self.assertEqual((self.root / "job-polls").read_text().splitlines(), ["jobs"])
        self.assertEqual((self.state / "wireguard.key").read_bytes(), identity)
        self.assertEqual(self.plan.read_bytes(), plan)
        self.assertFalse((self.root / "luci-requests").exists())

    def test_addon_refuses_foreign_target_plan_and_live_interface(self):
        self.install_addon()
        for blocker in ("target", "plan", "interface"):
            with self.subTest(blocker=blocker):
                (self.root / "target").write_text("mediatek/mt7622" if blocker == "target" else "mediatek/filogic")
                if blocker == "plan":
                    self.plan.parent.mkdir(0o700)
                    self.plan.write_text("owner's existing plan\n")
                if blocker == "interface":
                    self.plan.unlink()
                    (self.root / "nxsvc-present").touch()
                run = subprocess.run([BUSYBOX, "ash", self.agent, "standalone-claim"], text=True,
                                     env=os.environ | {"FIXTURE": str(self.root)}, capture_output=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse((self.state / "standalone.sha256").exists())
                self.assertFalse((self.root / "requests").exists())

    def test_discovery_retries_luci_after_tunnel_without_interrupting_jobs(self):
        self.install_discovery_fixture()
        self.run_agent("tick")
        (self.root / "approved").touch()
        unavailable = self.root / "luci-unavailable"
        unavailable.touch()
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        self.assert_enrolled()
        self.assertEqual((self.root / "luci-requests").read_text().splitlines(), ["luci-tls"])

        self.run_agent("tick")
        self.assertEqual((self.root / "job-polls").read_text().splitlines(), ["jobs"])
        self.assertEqual((self.root / "luci-requests").read_text().splitlines(), ["luci-tls"])
        unavailable.unlink()
        (self.run_dir / "luci-retry.state").unlink()
        self.run_agent("tick")
        self.assertEqual((self.root / "job-polls").read_text().splitlines(), ["jobs", "jobs"])
        self.assertEqual((self.root / "luci-requests").read_text().splitlines(), ["luci-tls", "luci-tls"])
        self.assert_enrolled()

    def test_discovery_recovers_lost_response_through_polling(self):
        self.install_discovery_fixture()
        (self.root / "lose-response").touch()
        self.run_agent("tick")
        self.assertFalse(self.plan.exists())
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")
        status = json.loads(self.run_agent("status"))
        self.assertEqual(status["verification_code"], VERIFICATION_CODE)
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["discover", "discovery-status"])

    def test_discovery_reuses_unregistered_local_identity_after_an_upgrade(self):
        self.install_discovery_fixture()
        self.state.mkdir(0o700)
        original = self.state / "wireguard.key"
        original.write_text(KEY + "\n")
        original.chmod(0o600)
        inode = original.stat().st_ino

        self.run_agent("tick")
        self.assertEqual(json.loads(self.run_agent("status"))["registration"], "pending")
        self.assertFalse(self.plan.exists())
        (self.root / "approved").touch()
        (self.run_dir / "retry.state").unlink()
        self.run_agent("tick")

        self.assert_enrolled()
        self.assertEqual(original.stat().st_ino, inode)
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["discover", "discovery-status"])

    def test_discovery_keeps_saved_tunnel_under_existing_configuration(self):
        self.install_discovery_fixture()
        self.state.mkdir(0o700)
        original = self.state / "wireguard.key"
        original.write_text(KEY + "\n")
        original.chmod(0o600)
        self.plan.parent.mkdir(0o700)
        self.plan.write_text("existing plan\n")
        self.plan.chmod(0o600)

        self.assertFalse(json.loads(self.run_agent("status"))["discovery"])
        self.run_agent("tick")

        self.assertEqual(original.read_text(), KEY + "\n")
        self.assertEqual(self.plan.read_text(), "existing plan\n")
        self.assertFalse((self.root / "requests").exists())
        self.assertFalse((self.state / "discovery.sha256").exists())

    def test_discovery_does_not_replace_an_invalid_local_identity(self):
        self.install_discovery_fixture()
        self.state.mkdir(0o700)
        original = self.state / "wireguard.key"
        original.write_text("existing key\n")
        original.chmod(0o600)
        self.run_agent("tick")
        self.assertEqual(original.read_text(), "existing key\n")
        self.assertFalse((self.root / "requests").exists())
        self.assertFalse((self.state / "discovery.sha256").exists())


if __name__ == "__main__":
    unittest.main()
