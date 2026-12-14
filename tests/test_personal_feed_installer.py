import base64
import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest


GENERATOR = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/make-nx-connect-installer.py"))


class PersonalInstallerTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.repo = self.root / "Repository"
        self.release = "25.12.6"
        self.feed = self.repo / "releases" / self.release / GENERATOR["ARCH"]
        self.feed.mkdir(parents=True)
        for name in (*[p + "-1.0-r1.apk" for p in GENERATOR["CLIENTS"]], "packages.adb", "nx-local-apk.pem"):
            (self.feed / name).write_bytes(name.encode())
        self.output = self.root / "install-my-nx-connect.sh"
        self.args = [(self.release, "6.12.1~abcdef-r1", "f" * 64)]

    def test_installer_contains_only_the_selected_feed_and_its_pins(self):
        GENERATOR["generate"](self.repo, self.output, self.args)
        script = self.output.read_bytes()
        expected = hashlib.sha256(script).hexdigest()
        self.assertEqual(self.output.with_suffix(".sh.sha256").read_text().split(), [expected, self.output.name])
        encoded = script.split(b"\nNX_DATA_25_12_6_BEGIN\n")[1].split(b"\nNX_DATA_25_12_6_END\n")[0]
        payload = base64.b64decode(encoded)
        self.assertIn(hashlib.sha256(payload).hexdigest().encode(), script)
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            self.assertEqual(set(archive.getnames()), {p.name for p in self.feed.iterdir()} | {"files.sha256"})
            for path in self.feed.iterdir():
                self.assertEqual(archive.extractfile(path.name).read(), path.read_bytes())
        self.assertNotIn(b"@RELEASE_CASES@", script)
        self.assertNotIn(b"@FEED_INSTALLER@", script)
        command = (self.root / "nx-connect.cmd").read_bytes()
        header = command[:-len(script)]
        self.assertTrue(command.endswith(script))
        line = header.count(b"\n") + 1
        self.assertIn(f"tail -n +{line} ".encode(), header)
        self.assertIn(expected.encode(), header)
        self.assertEqual((self.root / "nx-connect.cmd.sha256").read_text().split(),
                         [hashlib.sha256(command).hexdigest(), "nx-connect.cmd"])

    def test_extra_file_is_never_embedded(self):
        (self.feed / "private.key").write_text("fixture")
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            GENERATOR["generate"](self.repo, self.output, self.args)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(os.name == "posix" and shutil.which("flock"), "requires a POSIX shell and flock")
    def test_updating_local_feed_keeps_snapshot_matching_transaction_progress(self):
        guest = self.root / "router"
        release_file = guest / "etc/openwrt_release"
        release_file.parent.mkdir(parents=True)
        release_file.write_text(f"DISTRIB_TARGET=mediatek/filogic\nDISTRIB_RELEASE={self.release}\n"
                                f"DISTRIB_ARCH={GENERATOR['ARCH']}\n")
        store = guest / "usr/share/nx-connect-repository"
        active = store / "releases" / self.release / GENERATOR["ARCH"]
        generic = (GENERATOR["TOOLS"] / "install-nx-connect-feed.sh").read_text(encoding="utf-8").rstrip()
        # A previous successful install already owns the persistent config. The
        # same config exists on both failure paths, so it cannot identify progress.
        simulated = """#!/bin/sh
set -eu
case "$PHASE" in
    before) exit 31 ;;
    after) [ "$NX_FEED_NOTIFY" = fd3 ]; printf '%s\\n' started >&3; exit 32 ;;
    first)
        mkdir -p "$GUEST/etc/apk/repositories.d"
        printf '# NX Connect repository\\n# key-sha256 %s\\n@nx_connect %s/releases/25.12.6/aarch64_cortex-a53/packages.adb\\n' \\
            "$3" "${1#file://}" > "$GUEST/etc/apk/repositories.d/nx-connect.list" ;;
    *) exit 99 ;;
esac"""

        def launch(phase):
            GENERATOR["generate"](self.repo, self.output, self.args)
            script = self.output.read_text(encoding="utf-8")
            self.assertEqual(script.count(generic), 1)
            script = script.replace(generic, "@SIMULATED_INSTALLER@").replace("$(id -u)", "0")
            for path in ("/etc/", "/usr/sbin/", "/usr/share/"):
                script = script.replace(path, str(guest) + path)
            self.output.write_text(script.replace("@SIMULATED_INSTALLER@", simulated), encoding="utf-8")
            env = dict(os.environ, PHASE=phase, GUEST=str(guest))
            return subprocess.run(["sh", self.output], text=True, capture_output=True, env=env)

        original = (self.feed / "packages.adb").read_bytes()
        result = launch("first")
        self.assertEqual(result.returncode, 0, result.stderr)
        old = active.readlink()
        (self.feed / "packages.adb").write_bytes(b"second signed index fixture")
        new = Path(".nx-" + GENERATOR["snapshot"](self.repo, self.release)[1])
        self.assertNotEqual(old, new)
        result = launch("before")
        self.assertEqual(result.returncode, 31, result.stderr)
        self.assertEqual(active.readlink(), old)
        self.assertEqual((active / "packages.adb").read_bytes(), original)
        self.assertFalse((active.parent / new).exists())
        result = launch("after")
        self.assertEqual(result.returncode, 32, result.stderr)
        self.assertEqual(active.readlink(), new)
        self.assertEqual((active / "packages.adb").read_bytes(), b"second signed index fixture")
