#!/usr/bin/env python3
"""Run the Netis upgrade gate without calling real sysupgrade."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "files/usr/sbin/nx-safe-sysupgrade"
BUSYBOX = shutil.which("busybox")
FIRMWARE = bytes.fromhex("d00dfeed") + b"n" * 8188
DIGEST = hashlib.sha256(FIRMWARE).hexdigest()


@unittest.skipUnless(BUSYBOX, "BusyBox is required")
class SafeSysupgradeTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="nx-upgrade-")))
        self.board = root / "board"
        self.board.write_text("netis,nx31\n")
        self.meminfo = root / "meminfo"
        self.meminfo.write_text("MemAvailable: 100000 kB\n")
        self.storage = root / "tmpfs"
        self.storage.mkdir()
        self.staging = self.storage / "nx-sysupgrade"
        self.bin = root / "bin"
        self.bin.mkdir()
        self.log = root / "calls"
        self.stub("id", '#!/bin/sh\nprintf "%s\\n" "$FIXTURE_UID"\n')
        self.stub("stat", '''#!/bin/sh
if [ "$1" = -f ]; then printf '%s\n' "$FIXTURE_FSTYPE"; else exec /usr/bin/stat "$@"; fi
''')
        self.stub("df", '''#!/bin/sh
printf 'Filesystem 1K-blocks Used Available Use%% Mounted on\n'
printf 'tmpfs 120000 0 %s 0%% fixture\n' "$FIXTURE_FREE_KIB"
''')
        self.stub("sysupgrade", '''#!/bin/sh
printf '%s\n' "$*" >> "$FIXTURE_LOG"
printf 'native diagnostic\n'
if [ "$1" = -T ]; then exit "$FIXTURE_TEST_RC"; fi
exit "$FIXTURE_APPLY_RC"
''')
        for applet in ("awk", "cat", "head", "hexdump", "mkdir", "mv", "rm", "rmdir", "sha256sum"):
            (self.bin / applet).symlink_to(BUSYBOX)
        script = SCRIPT.read_text()
        replacements = {
            "PATH=/usr/sbin:": f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:",
            "tmp_dir=/tmp\n": f"tmp_dir={shlex.quote(str(self.storage))}\n",
            "board_file=/tmp/sysinfo/board_name": f"board_file={shlex.quote(str(self.board))}",
            "meminfo=/proc/meminfo": f"meminfo={shlex.quote(str(self.meminfo))}",
            "sysupgrade=/sbin/sysupgrade": f"sysupgrade={shlex.quote(str(self.bin / 'sysupgrade'))}",
            "0 700 $device": f"{os.getuid()} 700 $device",
            "0 600 1 $device": f"{os.getuid()} 600 1 $device",
        }
        for original, replacement in replacements.items():
            script = script.replace(original, replacement)
        wrapped = root / "nx-safe-sysupgrade"
        wrapped.write_text(script)
        self.command = [BUSYBOX, "ash", str(wrapped)]
        self.environment = os.environ | {
            "FIXTURE_UID": "0",
            "FIXTURE_FSTYPE": "tmpfs",
            "FIXTURE_FREE_KIB": "100000",
            "FIXTURE_TEST_RC": "0",
            "FIXTURE_APPLY_RC": "0",
            "FIXTURE_LOG": str(self.log),
        }

    def stub(self, name, script):
        target = self.bin / name
        target.write_text(script)
        target.chmod(0o700)

    def invoke(self, *args, data=b"", **env):
        return subprocess.run(
            [*self.command, *args], input=data, capture_output=True,
            env=self.environment | env, timeout=10,
        )

    def stage(self, mode=None):
        args = () if mode is None else (mode,)
        result = self.invoke("stage", DIGEST, *args, data=FIRMWARE)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def reject(self, result, detail):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(detail.encode(), result.stderr)

    def test_keep_is_default_and_admission_is_single_use(self):
        staged = self.stage()
        self.assertRegex(staged["id"], r"^[0-9a-f]{32}$")
        self.assertEqual(staged, {"id": staged["id"], "sha256": DIGEST, "mode": "keep", "size": len(FIRMWARE)})
        apply = ("apply", staged["id"], DIGEST, "keep", "confirm")
        self.reject(self.invoke("stage", DIGEST, data=FIRMWARE), "already staged")
        result = self.invoke(*apply)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), staged | {"status": "accepted"})
        calls = self.log.read_text().splitlines()
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0].startswith("-T "))
        self.assertTrue(calls[1].startswith("-T "))
        self.assertEqual(calls[2], str(self.staging / "applying/image.itb"))
        self.reject(self.invoke(*apply), "already been accepted")
        self.assertEqual(self.invoke("discard", staged["id"]).returncode, 0)
        self.assertTrue((self.staging / "applying/image.itb").exists())

    def test_clean_requires_matching_mode_and_distinct_confirmation(self):
        staged = self.stage("clean")
        image_id = staged["id"]
        self.reject(self.invoke("apply", image_id, DIGEST, "clean", "confirm"), "Usage")
        self.reject(self.invoke("apply", image_id, DIGEST, "keep", "confirm"), "does not match")
        self.reject(self.invoke("apply", "f" * 32, DIGEST, "clean", "confirm-clean"), "does not match")
        result = self.invoke("apply", image_id, DIGEST, "clean", "confirm-clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), staged | {"status": "accepted"})
        self.assertEqual(self.log.read_text().splitlines()[-1], f"-n {self.staging}/applying/image.itb")

    def test_board_identity_privilege_and_tmpfs_are_required(self):
        args = ("stage", DIGEST)
        self.reject(self.invoke(*args, data=FIRMWARE, FIXTURE_UID="1000"), "Run as root")
        self.reject(self.invoke(*args, data=FIRMWARE, FIXTURE_FSTYPE="ext2/ext3"), "requires a tmpfs")
        self.board.write_text("bananapi,bpi-r4-pro-8x\n")
        self.reject(self.invoke(*args, data=FIRMWARE), "Only the Netis NX31")
        self.assertFalse(self.staging.exists())

    def test_rejects_bad_hash_header_and_native_validation(self):
        bad_header = b"test" + FIRMWARE[4:]
        self.reject(self.invoke("stage", "1" * 64, data=FIRMWARE), "SHA-256 does not match")
        self.reject(self.invoke("stage", hashlib.sha256(bad_header).hexdigest(), data=bad_header), "not a FIT")
        self.reject(self.invoke("stage", DIGEST, data=FIRMWARE, FIXTURE_TEST_RC="1"), "OpenWrt rejected")
        self.assertFalse((self.staging / "incoming").exists())
        self.assertFalse((self.staging / "ready").exists())

    def test_resource_and_length_limits_prevent_publication(self):
        args = ("stage", DIGEST)
        self.reject(self.invoke(*args, data=b"x", FIXTURE_FREE_KIB="15000"), "Insufficient RAM or tmpfs")
        self.reject(self.invoke(*args, data=b"x"), "outside the permitted range")
        big = FIRMWARE + bytes(33554433 - len(FIRMWARE))
        self.reject(self.invoke(*args, data=big), "exceeds the firmware size or memory limit")
        self.meminfo.write_text("MemAvailable: 16200 kB\n")
        self.reject(self.invoke(*args, data=FIRMWARE), "Insufficient RAM or tmpfs")
        self.assertFalse((self.staging / "incoming").exists())
        self.assertFalse((self.staging / "ready").exists())

    def test_apply_revalidates_current_hash_resources_and_image(self):
        staged = self.stage()
        apply = ("apply", staged["id"], DIGEST, "keep", "confirm")
        image = self.staging / "ready/image.itb"
        self.reject(self.invoke(*apply, FIXTURE_FREE_KIB="12000"), "Insufficient RAM or tmpfs")
        image.write_bytes(FIRMWARE + b"x")
        self.reject(self.invoke(*apply), "SHA-256 does not match")
        image.write_bytes(FIRMWARE)
        self.reject(self.invoke(*apply, FIXTURE_TEST_RC="1"), "OpenWrt rejected")
        image.unlink()
        image.symlink_to(self.board)
        self.reject(self.invoke(*apply), "not a private regular file")
        self.assertFalse((self.staging / "applying").exists())

    def test_discard_is_scoped_and_idempotent(self):
        staged = self.stage()
        untouched = self.storage / "keep-me"
        untouched.write_text("outside staging")
        self.reject(self.invoke("discard", "f" * 32), "does not match")
        self.assertTrue((self.staging / "ready/image.itb").exists())
        self.assertEqual(self.invoke("discard", staged["id"]).returncode, 0)
        self.assertEqual(self.invoke("discard", staged["id"]).returncode, 0)
        self.assertFalse((self.staging / "ready").exists())
        self.assertEqual(untouched.read_text(), "outside staging")

    def test_lock_rejects_a_concurrent_request(self):
        self.staging.mkdir(mode=0o700)
        lock = self.staging / "lock"
        lock.touch(mode=0o600)
        with lock.open("ab") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.reject(self.invoke("stage", DIGEST, data=FIRMWARE), "operation is in progress")
        self.assertEqual(self.stage()["size"], len(FIRMWARE))


if __name__ == "__main__":
    unittest.main()
