#!/usr/bin/env python3
"""Exercise the OpenWrt wrappers with isolated clock, UCI, and controller fixtures."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

FILES = Path(__file__).resolve().parents[1] / "files"
ID = "0123456789abcdef0123456789abcdef"
SHELL = [shutil.which("busybox"), "ash"] if shutil.which("busybox") else ["/bin/sh"]


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        area = self.enterContext(tempfile.TemporaryDirectory(prefix="nx-backup-schedule-"))
        self.root = Path(area)
        self.volume = self.root / "volume"
        self.volume.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.calls = self.root / "calls"
        self.key = self.root / "key"
        self.key.write_text("fake key fixture\n")
        self.device = self.root / "fixture-device"
        self.device.touch()
        self.env = os.environ | {
            "NX_FIXTURE_VOLUME": str(self.volume),
            "NX_FIXTURE_DEVICE": str(self.device),
            "NX_FIXTURE_KEY": str(self.key),
            "NX_FIXTURE_CALLS": str(self.calls),
            "NX_FIXTURE_PRESENT": "1",
            "NX_FIXTURE_ENABLED": "1",
            "NX_FIXTURE_SCHEDULE": "03:00",
            "NX_FIXTURE_ID": ID,
        }
        self.set_clock("2026-03-09T08:30:00")
        self.stub("uci", """#!/bin/sh
case "$3" in
    nx_backup.main.enabled) printf '%s\\n' "$NX_FIXTURE_ENABLED" ;;
    nx_backup.main.time) printf '%s\\n' "$NX_FIXTURE_SCHEDULE" ;;
    nx_backup.main.frequency) printf '%s\\n' "$NX_FIXTURE_FREQUENCY" ;;
    nx_backup.main.weekday) printf '%s\\n' "$NX_FIXTURE_WEEKDAY" ;;
    nx_backup.main.mountpoint) printf '%s\\n' "$NX_FIXTURE_VOLUME" ;;
    nx_backup.main.uuid) printf '%s\\n' "$NX_FIXTURE_UUID" ;;
    nx_backup.main.key_file) printf '%s\\n' "$NX_FIXTURE_KEY" ;;
    nx_backup.main.controller) printf '%s\\n' "$NX_FIXTURE_CONTROLLER" ;;
    *) exit 1 ;;
esac
""")
        self.stub("date", """#!/bin/sh
if [ "$1" = '+%s %Y%m%d %H:%M:%S %w' ]; then
    printf '%s\\n' "$NX_FIXTURE_CLOCK"
else
    exec /usr/bin/date "$@"
fi
""")
        self.stub("id", "#!/bin/sh\n[ \"$1\" = -u ] && printf '0\\n'\n")
        self.stub("block", """#!/bin/sh
[ "$1" = info ] && [ "$2" = "$NX_FIXTURE_DEVICE" ] || exit 1
if [ -n "$NX_FIXTURE_VOLUME_UUID" ]; then
    printf '%s: UUID="%s" LABEL="Optane UUID="fake" label" TYPE="ext4"\\n' "$2" "$NX_FIXTURE_VOLUME_UUID"
else
    printf '%s: LABEL="Optane UUID="c9ee-3fab" label" TYPE="ext4"\\n' "$2"
fi
""")
        self.stub("jsonfilter", """#!/usr/bin/env python3
import json, sys
print(json.load(sys.stdin)[sys.argv[2][2:]])
""")
        self.stub("nx-controller", """#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
command = sys.argv[1]
flags = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if command == 'backup':
    with Path(os.environ['NX_FIXTURE_CALLS']).open('a') as calls:
        calls.write('backup\\n')
    time.sleep(float(os.environ.get('NX_FIXTURE_DELAY', '0')))
    result = {'id': os.environ['NX_FIXTURE_ID'], 'created_at': '2026-03-09T12:30:00Z', 'restored_bytes': 4000}
    with Path(flags['-output']).open('x') as out:
        json.dump(result, out)
else:
    if os.environ.get('NX_FIXTURE_BAD_VERIFY') == '1':
        sys.exit(1)
    result = json.loads(Path(flags['-archive']).read_text())
    if command == 'restore':
        assert flags['-confirm'] == result['id']
        (Path(flags['-target']) / 'etc').mkdir()
    else:
        assert command == 'backup-verify'
print(json.dumps(result))
""")
        common = (FILES / "usr/libexec/nx-backup-common").read_text()
        common = common.replace("/usr/sbin/nx-controller", shlex.quote(str(self.bin / "nx-controller")))
        common = common.replace("/var/run/nx-backup", shlex.quote(str(self.root / "lock")))
        common = common.replace("'0 700'", f"'{os.getuid()} 700'")
        common += """
nx_enter_volume() {
    [ "$NX_FIXTURE_PRESENT" = 1 ] || nx_fail 'fixture media absent'
    cd -- "$1" || nx_fail 'fixture cannot enter mount'
    nx_volume_source="$NX_FIXTURE_DEVICE"
    nx_volume_device="$(stat -c '%d' -- .)"
}
"""
        self.common = self.root / "nx-backup-common"
        self.common.write_text(common)
        self.launchers = {}
        for name in ("nx-backup", "nx-ssd-restore"):
            launcher = (FILES / "usr/sbin" / name).read_text()
            launcher = launcher.replace("/usr/libexec/nx-backup-common", shlex.quote(str(self.common)))
            launcher = launcher.replace("PATH=/usr/sbin:", "PATH=" + shlex.quote(str(self.bin)) + ":/usr/sbin:")
            launcher = launcher.replace("0 700 $nx_volume_device", f"{os.getuid()} 700 $nx_volume_device")
            path = self.root / name
            path.write_text(launcher)
            self.launchers[name] = path

    def stub(self, name, contents):
        file = self.bin / name
        file.write_text(contents)
        file.chmod(0o700)

    def set_clock(self, wall):
        clock = datetime.fromisoformat(wall).replace(tzinfo=ZoneInfo("America/New_York"))
        self.env["NX_FIXTURE_CLOCK"] = f"{int(clock.timestamp())} {clock:%Y%m%d %H:%M:%S %w}"
        self.env["TZ"] = "America/New_York"

    def run_wrapper(self, wrapper, *args, **env):
        return subprocess.run(
            [*SHELL, self.launchers[wrapper], *args], env=self.env | env,
            capture_output=True, text=True, timeout=10,
        )

    def tick(self, **env):
        return self.run_wrapper("nx-backup", "tick", **env)

    def backup_count(self):
        return self.calls.read_text().count("backup") if self.calls.exists() else 0

    def test_completed_slot_runs_once(self):
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.backup_count(), 1)
        self.assertEqual((self.volume / "nx-backups/.last-success").read_text(), "20260309\n")

    def test_missed_slot_before_today_schedule_and_missing_media(self):
        # New York jumps forward March 8. The boot time uses the previous
        # calendar day even though subtracting 24h would land on March 7.
        self.set_clock("2026-03-09T00:30:00")
        self.assertNotEqual(self.tick(NX_FIXTURE_PRESENT="0").returncode, 0)
        self.assertEqual(self.backup_count(), 0)
        self.assertFalse((self.volume / "nx-backups").exists())
        self.assertEqual(self.tick().returncode, 0)
        self.assertTrue((self.volume / "nx-backups/nx-bpi-20260308.nxbackup").is_file())
        self.assertEqual((self.volume / "nx-backups/.last-success").read_text(), "20260308\n")
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.backup_count(), 1)

    def test_weekly_before_and_after_schedule_deduplicate_across_days(self):
        self.env.update(NX_FIXTURE_FREQUENCY="weekly", NX_FIXTURE_WEEKDAY="0")
        directory = self.volume / "nx-backups"
        self.set_clock("2026-03-15T02:45:00")
        first = self.tick()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue((directory / "nx-bpi-20260308.nxbackup").is_file())
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.backup_count(), 1)
        self.set_clock("2026-03-15T03:00:00")
        self.assertEqual(self.tick().returncode, 0)
        self.assertTrue((directory / "nx-bpi-20260315.nxbackup").is_file())
        self.set_clock("2026-03-16T08:30:00")
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.backup_count(), 2)
        self.assertEqual((directory / ".last-success").read_text(), "20260315\n")

    def test_weekly_boot_retries_latest_missed_slot_when_media_returns(self):
        self.env.update(NX_FIXTURE_FREQUENCY="weekly", NX_FIXTURE_WEEKDAY="4")
        self.set_clock("2026-03-17T08:30:00")
        self.assertNotEqual(self.tick(NX_FIXTURE_PRESENT="0").returncode, 0)
        self.assertFalse((self.volume / "nx-backups").exists())
        retry = self.tick()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertTrue((self.volume / "nx-backups/nx-bpi-20260312.nxbackup").is_file())
        self.assertEqual(self.backup_count(), 1)
        self.assertNotEqual(self.tick(NX_FIXTURE_WEEKDAY="7").returncode, 0)
        self.assertEqual(self.backup_count(), 1)

    def test_configured_uuid_requires_matching_filesystem(self):
        self.env["NX_FIXTURE_UUID"] = "C9EE-3FAB"
        for observed in ("", "c9ee-1234"):
            with self.subTest(observed=observed):
                result = self.tick(NX_FIXTURE_VOLUME_UUID=observed)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("UUID", result.stderr)
                self.assertFalse((self.volume / "nx-backups").exists())
        match = self.tick(NX_FIXTURE_VOLUME_UUID="c9ee-3fab")
        self.assertEqual(match.returncode, 0, match.stderr)
        self.assertEqual(self.backup_count(), 1)

    def test_configured_controller_is_shared_by_backup_and_restore(self):
        controller = self.bin / "alternate controller"
        invoked = self.root / "controller-invocations"
        self.stub(controller.name, f"""#!/bin/sh
printf '%s\\n' "$1" >> {shlex.quote(str(invoked))}
exec {shlex.quote(str(self.bin / 'nx-controller'))} "$@"
""")
        relative = self.tick(NX_FIXTURE_CONTROLLER=controller.name)
        self.assertNotEqual(relative.returncode, 0)
        self.assertFalse(invoked.exists())
        self.env["NX_FIXTURE_CONTROLLER"] = str(controller)
        backup = self.tick()
        self.assertEqual(backup.returncode, 0, backup.stderr)
        archive = self.volume / "nx-backups/nx-bpi-20260309.nxbackup"
        target = self.root / "ssd"
        target.mkdir()
        restore = self.run_wrapper("nx-ssd-restore", "restore", archive, target, self.key, ID)
        self.assertEqual(restore.returncode, 0, restore.stderr)
        self.assertEqual(invoked.read_text().splitlines(), ["backup", "backup-verify", "backup-verify", "restore"])

    def test_interrupted_verification_adopts_archive(self):
        self.assertNotEqual(self.tick(NX_FIXTURE_BAD_VERIFY="1").returncode, 0)
        archive = self.volume / "nx-backups/nx-bpi-20260309.nxbackup"
        before = archive.read_bytes()
        self.assertFalse((self.volume / "nx-backups/.last-success").exists())
        self.assertEqual(self.tick().returncode, 0)
        self.assertEqual(self.backup_count(), 1)
        self.assertEqual(archive.read_bytes(), before)

    def test_damaged_marker_adopts_only_verified_archive(self):
        self.assertEqual(self.tick().returncode, 0)
        directory = self.volume / "nx-backups"
        marker = directory / ".last-success"
        archive = directory / "nx-bpi-20260309.nxbackup"
        before = archive.read_bytes()
        for damaged in ("", "20260309", "bad\n", "20260309\ntrailing"):
            with self.subTest(damaged=damaged):
                marker.write_text(damaged)
                self.assertEqual(self.tick().returncode, 0)
                self.assertEqual(marker.read_text(), "20260309\n")
                self.assertEqual(archive.read_bytes(), before)
        marker.write_text("")
        archive.write_bytes(b"damaged archive")
        self.assertNotEqual(self.tick().returncode, 0)
        self.assertEqual(marker.read_text(), "")
        self.assertEqual(archive.read_bytes(), b"damaged archive")
        self.assertEqual(self.backup_count(), 1)

    def test_concurrent_boot_and_cron_share_lock(self):
        process = subprocess.Popen(
            [*SHELL, self.launchers["nx-backup"], "tick"],
            env=self.env | {"NX_FIXTURE_DELAY": "0.5"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            end = time.monotonic() + 3
            while not self.calls.exists() and time.monotonic() < end:
                time.sleep(0.01)
            self.assertTrue(self.calls.exists())
            self.assertEqual(self.tick().returncode, 0)
            stdout, stderr = process.communicate(timeout=6)
            self.assertEqual(process.returncode, 0, (stdout, stderr))
            self.assertEqual(self.backup_count(), 1)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=3)

    def test_restore_inspects_then_requires_matching_confirmation(self):
        self.assertEqual(self.tick().returncode, 0)
        archive = self.volume / "nx-backups/nx-bpi-20260309.nxbackup"
        target = self.root / "ssd"
        target.mkdir()
        command = ("nx-ssd-restore",)
        args = (archive, target, self.key)
        inspection = self.run_wrapper(*command, "inspect", *args)
        self.assertEqual(inspection.returncode, 0, inspection.stderr)
        self.assertEqual(json.loads(inspection.stdout)["id"], ID)
        self.assertFalse((target / "etc").exists())
        self.assertNotEqual(self.run_wrapper(*command, "restore", *args, "wrong").returncode, 0)
        self.assertFalse((target / "etc").exists())
        self.assertEqual(self.run_wrapper(*command, "restore", *args, ID).returncode, 0)
        self.assertTrue((target / "etc").is_dir())
        self.assertNotEqual(self.run_wrapper(*command, "restore", *args, ID).returncode, 0)

    def test_native_volume_guard_refuses_regular_directory(self):
        probe = subprocess.run(
            [*SHELL, "-c", '. "$1"; nx_enter_volume "$2"', "sh", FILES / "usr/libexec/nx-backup-common", self.volume],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(probe.returncode, 0)
        self.assertIn("not a read/write block-device mount", probe.stderr)
        self.assertEqual(list(self.volume.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
