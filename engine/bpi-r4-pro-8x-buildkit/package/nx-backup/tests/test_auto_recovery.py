#!/usr/bin/env python3
"""Exercise automatic BPI recovery without mounting media or changing the host."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


FILES = Path(__file__).resolve().parents[1] / "files"
BACKUP_ID = "0123456789abcdef0123456789abcdef"
OTHER_ID = "fedcba9876543210fedcba9876543210"
VOLUME_UUID = "c9ee-3fab"
WEEKLY_DATE = "20260308"
RECOVERY_ARCHIVE = "nx-bpi-recovery-20261206T231111Z-Ab1234.nxbackup"
DATABASE = "nx-controller/nx.db"
CERTIFICATE = "nx-controller/tls-chain.pem"
BACKUP_FILES = {
    DATABASE: "fixture database\n",
    CERTIFICATE: "fixture certificate\n",
    "nx-controller/tls.key": "fixture TLS key\n",
    "nx-controller/ca.pem": "fixture CA\n",
    "nx-wireguard/plan.json": "{}\n",
    "nx-wireguard/server.key": "fixture WireGuard key\n",
}
SHELL = [shutil.which("busybox"), "ash"] if shutil.which("busybox") else ["/bin/sh"]


class AutoRecoveryTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="nx-auto-recovery-")))
        self.system = root / "etc"
        self.system.mkdir(mode=0o700)
        (self.system / "nx-controller").mkdir(mode=0o700)
        (self.system / "config").mkdir(mode=0o700)
        self.factory = root / "rom" / "etc" / "config"
        self.factory.mkdir(parents=True)
        self.controller_conf = (
            "config controller 'main'\n"
            f"\toption database '{self.system / DATABASE}'\n"
            "config service 'admin'\n"
            "\toption enabled '1'\n"
            f"\toption tls_cert '{self.system / CERTIFICATE}'\n"
            f"\toption tls_key '{self.system / 'nx-controller/tls.key'}'\n"
        )
        self.enrollment_conf = (
            "config service 'enrollment'\n"
            "\toption enabled '1'\n"
            "\toption discovery_enabled '1'\n"
            f"\toption tls_cert '{self.system / 'nx-controller/enrollment.pem'}'\n"
            f"\toption tls_key '{self.system / 'nx-controller/enrollment.key'}'\n"
        )
        self.wireguard_conf = "config service 'main'\n\toption enabled '1'\n"
        (self.system / "config/nx_controller").write_text(self.controller_conf)
        (self.system / "config/nx_wireguard").write_text(self.wireguard_conf)
        self.backups = root / "volume" / "nx-backups"
        self.backups.mkdir(parents=True, mode=0o700)
        self.marker = self.backups / ".recovery-current"
        self.key = self.system / "nx-controller/backup.key"
        self.key.write_text("fixture key\n")
        self.key.chmod(0o600)
        self.device = root / "fixture-device"
        self.device.touch()
        self.bin = root / "bin"
        self.bin.mkdir()
        self.calls = root / "controller-calls"
        self.reloaded = root / "services-reloaded"
        self.env = os.environ | {
            "NX_TEST_SYSTEM": str(self.system),
            "NX_TEST_VOLUME": str(self.backups.parent),
            "NX_TEST_DEVICE": str(self.device),
            "NX_TEST_KEY": str(self.key),
            "NX_TEST_CONTROLLER": str(self.bin / "nx-controller"),
            "NX_TEST_CALLS": str(self.calls),
            "NX_TEST_RELOADS": str(self.reloaded),
            "NX_TEST_EXPECTED_UUID": VOLUME_UUID,
            "NX_TEST_PRESENT_UUID": VOLUME_UUID,
            "NX_TEST_RESTORE_ENABLED": "1",
            "NX_TEST_BACKUP_ID": BACKUP_ID,
            "NX_TEST_BACKUP_FILES": json.dumps(BACKUP_FILES),
        }
        self.stub("id", "#!/bin/sh\n[ \"$1\" = -u ] && printf '0\\n'\n")
        self.stub("sync", "#!/bin/sh\n[ \"${NX_TEST_FAIL_SYNC:-0}\" != 1 ]\n")
        self.stub("uci", """#!/usr/bin/env python3
import os, shlex, sys
from pathlib import Path
*flags, action, expression = sys.argv[1:]
assert flags[0] == '-q'
env = {
    'nx_backup.main.restore_on_boot': 'NX_TEST_RESTORE_ENABLED',
    'nx_backup.main.enabled': 'NX_TEST_RESTORE_ENABLED',
    'nx_backup.main.mountpoint': 'NX_TEST_VOLUME',
    'nx_backup.main.uuid': 'NX_TEST_EXPECTED_UUID',
    'nx_backup.main.key_file': 'NX_TEST_KEY',
    'nx_backup.main.controller': 'NX_TEST_CONTROLLER',
}
if flags == ['-q'] and expression in env:
    print(os.environ[env[expression]])
    sys.exit(0)
if flags == ['-q']:
    directory = Path(os.environ['NX_TEST_SYSTEM']) / 'config'
else:
    assert flags[1] == '-c' and flags[3] == '-P'
    directory = Path(flags[2])
    assert Path(flags[4]).is_dir() and Path(flags[4]).parent == directory.parent
package, *query = expression.split('.')
config = directory / package
if not config.is_file():
    sys.exit(1)
section = None
options = {}
for line in config.read_text().splitlines():
    row = shlex.split(line, comments=True)
    if not row:
        continue
    if row[0] == 'config' and len(row) == 3:
        section = row[2]
    elif row[0] == 'option' and len(row) == 3 and section:
        options[section, row[1]] = row[2]
    else:
        sys.exit(1)
if action == 'show':
    sys.exit(0)
if action == 'get' and tuple(query) in options:
    print(options[tuple(query)])
    sys.exit(0)
sys.exit(1)
""")
        self.stub("nx-wireguard", """#!/usr/bin/env python3
import json, sys
from pathlib import Path
assert sys.argv[1] == 'validate'
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
if Path(args['-plan']).read_text() != '{}\\n' or Path(args['-key-file']).read_text() != 'fixture WireGuard key\\n':
    sys.exit(1)
print(json.dumps({'role': 'server'}))
""")
        self.stub("block", """#!/bin/sh
[ "$1" = info ] && [ "$2" = "$NX_TEST_DEVICE" ] || exit 1
printf '%s: UUID="%s" TYPE="ext4"\\n' "$2" "$NX_TEST_PRESENT_UUID"
""")
        self.stub("jsonfilter", """#!/usr/bin/env python3
import json, sys
value = json.load(sys.stdin)[sys.argv[2][2:]]
print(value)
""")
        self.stub("nx-controller", """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

command = sys.argv[1]
flags = dict(zip(sys.argv[2::2], sys.argv[3::2]))
with Path(os.environ['NX_TEST_CALLS']).open('a') as calls:
    calls.write(command + '\\n')
if command == 'restore-phone-network':
    member = Path(flags['-file'])
    assert member.read_text() == 'fixture phone network'
    assert not (Path(os.environ['NX_TEST_SYSTEM']) / 'nx-controller/nx.db').exists()
    if '-apply' in sys.argv and os.environ.get('NX_TEST_PHONE_FAIL'):
        sys.exit('fixture phone configuration conflict')
    sys.exit(0)
if command == 'check':
    assert Path(flags['-database']).read_text() == 'fixture database\\n'
    print(json.dumps({'integrity': 'ok', 'devices': 0}))
    sys.exit(0)
if Path(flags['-key-file']).read_text() != 'fixture key\\n':
    sys.exit('fixture backup authentication failed')
if command == 'backup':
    archive = {'id': os.environ['NX_TEST_BACKUP_ID'], 'files': json.loads(os.environ['NX_TEST_BACKUP_FILES'])}
    Path(flags['-output']).write_text(json.dumps(archive))
else:
    try:
        archive = json.loads(Path(flags['-archive']).read_text())
    except (OSError, ValueError):
        sys.exit('fixture backup authentication failed')
if command == 'restore':
    assert flags['-confirm'] == archive['id']
    directory = Path(flags['-target']) / 'etc'
    directory.mkdir(mode=0o700)
    for name, value in archive['files'].items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(value)
        path.chmod(0o600)
elif command != 'backup':
    assert command == 'backup-verify'
print(json.dumps({'id': archive['id'], 'restored_bytes': 4000}))
""")
        self.stub("ubus", """#!/bin/sh
[ "$*" = "call network reload" ] || exit 1
printf 'network reload\\n' >> "$NX_TEST_RELOADS"
""")
        services = self.system / "init.d"
        services.mkdir()
        for name in ("nx-wireguard", "nx-controller"):
            service = services / name
            service.write_text("""#!/bin/sh
case "$1" in
    running|status) exit 1 ;;
    start|restart|reload) printf '%s %s\\n' "${0##*/}" "$1" >> "$NX_TEST_RELOADS" ;;
    *) exit 1 ;;
esac
""")
            service.chmod(0o700)
        common = (FILES / "usr/libexec/nx-backup-common").read_text()
        common = common.replace("/var/run/nx-backup", shlex.quote(str(root / "lock")))
        common = common.replace("0 700", f"{os.getuid()} 700")
        common += """
nx_enter_volume() {
    [ "$1" = "$NX_TEST_VOLUME" ] || nx_fail 'unexpected fixture media'
    cd -- "$1" || nx_fail 'fixture cannot enter mount'
    nx_volume_source="$NX_TEST_DEVICE"
    nx_volume_device="$(stat -c '%d' -- .)"
}
"""
        common_path = root / "nx-backup-common"
        common_path.write_text(common)
        launcher = (FILES / "usr/sbin/nx-ssd-recover").read_text()
        self.assertIn("system=/etc\n", launcher)
        launcher = launcher.replace("system=/etc\n", "system=" + shlex.quote(str(self.system)) + "\n")
        launcher = launcher.replace("factory_config=/rom/etc/config\n", "factory_config=" + shlex.quote(str(self.factory)) + "\n")
        launcher = launcher.replace("PATH=/usr/sbin:", "PATH=" + shlex.quote(str(self.bin)) + ":/usr/sbin:")
        launcher = launcher.replace("/usr/libexec/nx-backup-common", shlex.quote(str(common_path)))
        for mode in (600, 700, 750, 755):
            launcher = launcher.replace(f"0 {mode}", f"{os.getuid()} {mode}")
        self.launcher = root / "nx-ssd-recover"
        self.launcher.write_text(launcher)

    def stub(self, name, contents):
        path = self.bin / name
        path.write_text(contents)
        path.chmod(0o700)

    def archive(self, *, files=None, backup_id=BACKUP_ID, weekly=False):
        if weekly:
            name = f"nx-bpi-{WEEKLY_DATE}.nxbackup"
            marker = self.backups / ".last-success"
            marker.write_text(WEEKLY_DATE + "\n")
            marker.chmod(0o600)
        else:
            name = RECOVERY_ARCHIVE
            self.marker.write_text(f"{name}\t{backup_id}\n")
            self.marker.chmod(0o600)
        path = self.backups / name
        archived = BACKUP_FILES | {"config/nx_controller": self.controller_conf + "# configuration from archive\n"}
        path.write_text(json.dumps({"id": backup_id, "files": archived if files is None else files}))
        path.chmod(0o600)
        return path

    def run_recovery(self, action="boot", **env):
        return subprocess.run(
            [*SHELL, self.launcher, action], env=self.env | env,
            capture_output=True, text=True, timeout=10,
        )

    def controller_calls(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def assert_recovery_rejected(self, result):
        self.assertNotEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertFalse((self.system / DATABASE).exists())

    def test_boot_restores_verified_snapshot_once(self):
        archive = self.archive()
        original = archive.read_bytes()
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, contents in BACKUP_FILES.items():
            self.assertEqual((self.system / path).read_text(), contents)
        self.assertEqual((self.system / "config/nx_controller").read_text(), self.controller_conf)
        self.assertFalse(self.reloaded.exists())
        self.assertEqual(archive.read_bytes(), original)
        calls = self.controller_calls()
        self.assertIn("restore", calls)
        self.assertLess(calls.index("backup-verify"), calls.index("restore"))
        self.assertEqual(self.run_recovery().returncode, 0)
        self.assertEqual(self.controller_calls(), calls)

    def test_boot_uses_latest_verified_weekly_archive_without_snapshot(self):
        self.archive(weekly=True)
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.system / DATABASE).read_text(), BACKUP_FILES[DATABASE])

    def test_phone_is_restored_before_database_and_retriable_on_failure(self):
        phone = "nx-controller/phone-network.json"
        self.archive(files=BACKUP_FILES | {phone: "fixture phone network"})
        result = self.run_recovery("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.reloaded.exists())
        self.assert_recovery_rejected(self.run_recovery(NX_TEST_PHONE_FAIL="1"))
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.system / DATABASE).read_text(), BACKUP_FILES[DATABASE])
        self.assertEqual(self.reloaded.read_text(), "network reload\n")
        self.assertFalse((self.system / phone).exists())

    def test_boot_restores_optional_enrollment_tls_pair(self):
        pair = {
            "nx-controller/enrollment.pem": "fixture enrollment certificate\n",
            "nx-controller/enrollment.key": "fixture private enrollment key\n",
        }
        self.archive(files=BACKUP_FILES | pair)
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, contents in pair.items():
            restored = self.system / path
            self.assertEqual(restored.read_text(), contents)
            self.assertEqual(restored.stat().st_mode & 0o777, 0o600)

    def test_incomplete_enrollment_pair_never_publishes_database(self):
        for name in ("enrollment.pem", "enrollment.key"):
            path = "nx-controller/" + name
            with self.subTest(path=path):
                self.archive(files=BACKUP_FILES | {path: "fixture TLS member\n"})
                result = self.run_recovery()
                self.assert_recovery_rejected(result)
                self.assertIn("complete pair", result.stderr)
                self.assertFalse((self.system / path).exists())

    def stage_unmodified_defaults(self):
        for name, config in {
            "nx_controller": self.controller_conf.replace("option enabled '1'", "option enabled '0'"),
            "nx_wireguard": self.wireguard_conf.replace("option enabled '1'", "option enabled '0'"),
        }.items():
            (self.system / "config" / name).write_text(config)
            (self.factory / name).write_text(config)

    def test_boot_restores_factory_disabled_services_from_verified_archive(self):
        self.stage_unmodified_defaults()
        selected = {
            "config/nx_controller": self.controller_conf + self.enrollment_conf,
            "config/nx_wireguard": self.wireguard_conf,
            "nx-controller/enrollment.pem": "fixture enrollment certificate\n",
            "nx-controller/enrollment.key": "fixture enrollment private key\n",
        }
        self.archive(files=BACKUP_FILES | selected)
        self.assertEqual(self.run_recovery("check").returncode, 0)
        self.assertFalse((self.system / DATABASE).exists())
        self.assertNotEqual((self.system / "config/nx_controller").read_text(), selected["config/nx_controller"])
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, contents in selected.items():
            self.assertEqual((self.system / path).read_text(), contents)
        self.assertTrue((self.system / DATABASE).is_file())

    def test_factory_recovery_requires_enrollment_tls_pair(self):
        self.stage_unmodified_defaults()
        self.archive(files=BACKUP_FILES | {"config/nx_controller": self.controller_conf + self.enrollment_conf})
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("complete pair", result.stderr)
        self.assertNotIn("discovery_enabled", (self.system / "config/nx_controller").read_text())

    def test_factory_recovery_rejects_an_invalid_wireguard_server_plan(self):
        self.stage_unmodified_defaults()
        self.archive(files=BACKUP_FILES | {
            "config/nx_controller": self.controller_conf,
            "config/nx_wireguard": self.wireguard_conf,
            "nx-wireguard/plan.json": "broken WireGuard plan\n",
        })
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("valid server settings", result.stderr)
        self.assertIn("enabled '0'", (self.system / "config/nx_wireguard").read_text())

    def test_factory_recovery_rejects_an_invalid_UCI_configuration(self):
        self.stage_unmodified_defaults()
        self.archive(files=BACKUP_FILES | {"config/nx_controller": "invalid config line\n"})
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("Invalid recovery configuration", result.stderr)

    def test_restore_installer_directory_as_one_unit(self):
        prefix = "nx-controller/installation/"
        marker = "nx-controller/installation-initialized"
        self.archive(files=BACKUP_FILES | {prefix + "ca.pem": "fixture CA", prefix + "client.sh": "fixture installer",
                                           prefix + "token.sha256": "fixture hash", marker: "done\n"})
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.system / (prefix + "client.sh")).read_text(), "fixture installer")
        self.assertEqual((self.system / marker).read_text(), "done\n")
        self.assertEqual((self.system / prefix).stat().st_mode & 0o777, 0o700)

    def test_ssd_restore_preserves_revoked_grant(self):
        marker = self.system / "nx-controller/installation-initialized"
        marker.write_text("done\n")
        self.archive(files=BACKUP_FILES | {"nx-controller/installation/token.sha256": "previous grant"})
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.system / "nx-controller/installation").exists())

    def test_existing_database_is_untouched(self):
        self.archive()
        database = self.system / DATABASE
        database.write_text("current database\n")
        result = self.run_recovery(NX_TEST_PRESENT_UUID="different-uuid")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(database.read_text(), "current database\n")
        self.assertEqual(self.controller_calls(), [])
        self.assertFalse((self.system / CERTIFICATE).exists())

    def test_bound_uuid_is_required_and_must_match(self):
        self.archive()
        for env in ({"NX_TEST_EXPECTED_UUID": ""}, {"NX_TEST_PRESENT_UUID": "different-uuid"}):
            with self.subTest(env=env):
                result = self.run_recovery(**env)
                self.assert_recovery_rejected(result)
                self.assertIn("UUID", result.stderr)
        self.assertEqual(self.controller_calls(), [])

    def test_wrong_key_and_corrupt_archive_never_publish_database(self):
        archive = self.archive()
        self.key.write_text("wrong key\n")
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("authentication failed", result.stderr)
        self.key.write_text("fixture key\n")
        archive.write_text("corrupt backup\n")
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("authentication failed", result.stderr)
        self.assertNotIn("restore", self.controller_calls())

    def test_marker_id_mismatch_does_not_fall_back_to_weekly(self):
        self.archive(weekly=True)
        archive = self.archive()
        self.marker.write_text(f"{archive.name}\t{OTHER_ID}\n")
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("does not match", result.stderr)
        self.assertNotIn("restore", self.controller_calls())

    def test_conflicting_tls_preserves_file_and_never_publishes_database(self):
        self.archive()
        certificate = self.system / CERTIFICATE
        certificate.write_text("already provisioned TLS certificate\n")
        result = self.run_recovery()
        self.assert_recovery_rejected(result)
        self.assertIn("conflicts with the archive", result.stderr)
        self.assertEqual(certificate.read_text(), "already provisioned TLS certificate\n")

    def test_interruption_before_database_publication_recovers_on_next_boot(self):
        self.archive()
        result = self.run_recovery(NX_TEST_FAIL_SYNC="1")
        self.assert_recovery_rejected(result)
        self.assertEqual((self.system / CERTIFICATE).read_text(), BACKUP_FILES[CERTIFICATE])
        result = self.run_recovery()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.system / DATABASE).read_text(), BACKUP_FILES[DATABASE])

    def test_check_validates_without_publishing(self):
        self.archive()
        result = self.run_recovery("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("backup-verify", self.controller_calls())
        self.assertFalse((self.system / DATABASE).exists())
        self.assertFalse((self.system / CERTIFICATE).exists())
        self.assertFalse(self.reloaded.exists())

    def test_retry_reloads_controller_before_wireguard_after_publication(self):
        self.archive()
        result = self.run_recovery("retry")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.system / DATABASE).read_text(), BACKUP_FILES[DATABASE])
        reloads = self.reloaded.read_text().splitlines()
        self.assertEqual(reloads, ["nx-controller reload", "nx-wireguard reload"])

    def test_disabled_recovery_leaves_missing_database_alone(self):
        self.archive()
        result = self.run_recovery(NX_TEST_RESTORE_ENABLED="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.system / DATABASE).exists())
        self.assertEqual(self.controller_calls(), [])

    def test_snapshot_records_only_the_verified_written_archive(self):
        database = self.system / DATABASE
        database.write_text("current database\n")
        result = self.run_recovery("snapshot")
        self.assertEqual(result.returncode, 0, result.stderr)
        archive, backup_id = self.marker.read_text().rstrip("\n").split("\t")
        self.assertEqual(backup_id, BACKUP_ID)
        self.assertRegex(archive, r"^nx-bpi-recovery-\d{8}T\d{6}Z-[A-Za-z0-9]{6}\.nxbackup$")
        self.assertEqual(json.loads((self.backups / archive).read_text())["id"], BACKUP_ID)
        self.assertEqual(self.controller_calls(), ["backup", "backup-verify"])
        self.assertEqual(database.read_text(), "current database\n")


if __name__ == "__main__":
    unittest.main()
