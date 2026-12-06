#!/usr/bin/env python3
"""Check NX Agent's boot-time permission recovery under BusyBox."""

import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest


FILES = Path(__file__).resolve().parents[1] / "files"
BUSYBOX = shutil.which("busybox")
STAT = shutil.which("stat")


@unittest.skipUnless(BUSYBOX and STAT, "BusyBox and stat are required")
class RestorePermissionsTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="nx-agent-permissions-")))
        self.state = root / "state"
        self.cron_log = root / "cron"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.stub("id", 'printf "0\\n"\n')
        # Use the real modes and inode numbers and model root ownership.
        self.stub("stat", f'''
metadata="$({shlex.quote(STAT)} "$@")" || exit "$?"
owner=0
if [ -n "$OTHER_OWNER" ] && [ "$3" -ef "$OTHER_OWNER" ]; then owner=1001; fi
printf '%s:%s\\n' "$owner" "${{metadata#*:}}"
''')
        self.stub("uci", '''
case "$3" in
    nx_agent.main.enabled) echo 1 ;;
    nx_agent.main.controller_url) echo https://controller.example.test ;;
    nx_agent.main.wan_device) echo eth0 ;;
    *) exit 1 ;;
esac
''')
        self.stub("wg", '''
[ "$1" = pubkey ] || exit 1
IFS= read -r key
[ "$key" = 'fixture private key' ] || exit 1
echo 'fixture public key'
''')
        (self.bin / "chmod").symlink_to(BUSYBOX)

        self.agent = root / "nx-agent"
        source = (FILES / "usr/sbin/nx-agent").read_text()
        source = source.replace("PATH=/usr/sbin:", f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:")
        source = source.replace("state_dir=/etc/nx-agent", f"state_dir={shlex.quote(str(self.state))}")
        source = source.replace("run_dir=/var/run/nx-agent", f"run_dir={shlex.quote(str(root / 'run'))}")
        self.agent.write_text(source)
        stat_stub = shlex.quote(str(self.bin / "stat"))
        self.stub("cron-install", f'''
[ "$*" = install ] || exit 1
printf '%s\\n' "$({stat_stub} -c '%u:%a' {shlex.quote(str(self.state))})" > {shlex.quote(str(self.cron_log))}
''')
        self.boot = root / "80-nx-agent"
        boot = (FILES / "etc/uci-defaults/80-nx-agent").read_text()
        command = shlex.join([BUSYBOX, "ash", str(self.agent)])
        boot = boot.replace("/usr/sbin/nx-agent", command)
        boot = boot.replace("/usr/libexec/nx-agent-cron", shlex.quote(str(self.bin / "cron-install")))
        self.boot.write_text(boot)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)

    def run_script(self, script, *args, other_owner=""):
        return subprocess.run(
            [BUSYBOX, "ash", script, *args],
            env=os.environ | {"OTHER_OWNER": str(other_owner)}, capture_output=True, text=True, timeout=10,
        )

    def setup_registered(self, mode):
        self.state.mkdir(mode)
        self.state.chmod(mode)
        files = {
            "wireguard.key": "fixture private key\n",
            "registration.state":
                "registered\nhttps://controller.example.test\neth0\n02:00:00:00:00:01\n"
                "fixture public key\n10.250.0.2\n\n\n",
        }
        for name, value in files.items():
            path = self.state / name
            path.write_text(value)
            path.chmod(0o600)
        return files

    def test_boot_recovers_restored_registration_before_cron(self):
        files = self.setup_registered(0o755)
        original_inode = self.state.stat().st_ino
        status = self.run_script(self.agent, "status")
        self.assertEqual(json.loads(status.stdout)["identity"], "invalid")
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o755)
        result = self.run_script(self.boot)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.cron_log.read_text(), "0:700\n")
        self.assertEqual(self.state.stat().st_ino, original_inode)
        for name, value in files.items():
            self.assertEqual((self.state / name).read_text(), value)
        status = json.loads(self.run_script(self.agent, "status").stdout)
        self.assertEqual(status["identity"], "ready")
        self.assertEqual(status["registration"], "registered")

    def test_working_directory_is_left_alone(self):
        self.setup_registered(0o700)
        before = self.state.stat()
        self.assertEqual(self.run_script(self.agent, "restore-permissions").returncode, 0)
        self.assertEqual(self.state.stat().st_ctime_ns, before.st_ctime_ns)

    def test_missing_directory_is_not_created(self):
        self.assertEqual(self.run_script(self.agent, "restore-permissions").returncode, 0)
        self.assertFalse(self.state.exists())

    def test_unexpected_modes_are_rejected(self):
        self.state.mkdir()
        for mode in (0o750, 0o775, 0o777, 0o1755):
            with self.subTest(mode=oct(mode)):
                self.state.chmod(mode)
                self.assertNotEqual(self.run_script(self.boot).returncode, 0)
                self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), mode)
                self.assertFalse(self.cron_log.exists())

    def test_other_owner_is_rejected(self):
        self.setup_registered(0o755)
        result = self.run_script(self.agent, "restore-permissions", other_owner=self.state)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o755)

    def test_directory_symlink_is_rejected(self):
        target = self.state.with_name("target")
        target.mkdir()
        target.chmod(0o755)
        self.state.symlink_to(target, target_is_directory=True)
        self.assertNotEqual(self.run_script(self.agent, "restore-permissions").returncode, 0)
        self.assertTrue(self.state.is_symlink())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_unsafe_private_files_block_recovery(self):
        self.setup_registered(0o755)
        private_key = self.state / "wireguard.key"
        private_key.chmod(0o644)
        self.assertNotEqual(self.run_script(self.agent, "restore-permissions").returncode, 0)
        private_key.chmod(0o600)
        self.assertNotEqual(
            self.run_script(self.agent, "restore-permissions", other_owner=private_key).returncode, 0
        )
        (self.state / "registration.poll").symlink_to(self.state / "missing")
        self.assertNotEqual(self.run_script(self.agent, "restore-permissions").returncode, 0)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
