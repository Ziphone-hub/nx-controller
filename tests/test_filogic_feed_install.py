import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "tools/install-nx-connect-feed.sh"


def archive_members(members):
    dest = io.BytesIO()
    with tarfile.open(fileobj=dest, mode="w:gz") as archive:
        for name, value in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(value)
            archive.addfile(member, io.BytesIO(value))
    return dest.getvalue()


@unittest.skipUnless(os.name == "posix" and shutil.which("flock"), "requires POSIX shell and flock")
class FeedInstallerTests(unittest.TestCase):
    """Run the actual script with fixture paths and a simulated system manager."""

    def setUp(self):
        test = tempfile.TemporaryDirectory()
        self.addCleanup(test.cleanup)
        self.work = Path(test.name)
        self.system = self.work / "router"
        self.repo = self.work / "feed"
        self.bin = self.work / "bin"
        for path in (self.repo, self.bin, self.system / "etc/opkg/keys",
                     self.system / "usr/sbin", self.system / "etc/nx-agent"):
            path.mkdir(parents=True)
        self.conf = self.system / "etc/opkg/nx-connect.conf"
        self.key = self.system / "etc/opkg/keys/1234567890abcdef"
        self.profile = b'{"test":"fixture owner"}\n'
        self.profile_hash = hashlib.sha256(self.profile).hexdigest()
        self.installed = self.system / "usr/share/nx-bpi-connect/profile.json"
        (self.system / "etc/openwrt_release").write_text(
            "DISTRIB_RELEASE=24.10.8\nDISTRIB_ARCH=aarch64_cortex-a53\nDISTRIB_TARGET=mediatek/filogic\n")
        (self.system / "etc/opkg.conf").write_text("option check_signature\n")
        self.launcher = self.work / "install.sh"
        # Leave paths in signed archive entries and file:// URL examples unchanged.
        original = INSTALLER.read_text(encoding="utf-8")
        paths = r"(?<![A-Za-z0-9_.$/-])/(etc|var|usr/sbin|usr/share)(?=/)"
        self.launcher.write_text(re.sub(paths, lambda m: str(self.system) + m[0], original), encoding="utf-8")
        self.write_command("id", "echo 0")
        self.write_command("uci", "exit 1")
        self.write_command("ip", "exit 1")
        self.write_command("wget", 'for url do :; done\ncp "$FIXTURE/${url##*/}" "$5"')
        self.write_command("usign", 'case "$1" in -F) echo 1234567890abcdef;; -V) [ ! -f "$FIXTURE/bad-signature" ];; *) exit 1;; esac')
        self.write_command("opkg", """
echo "$1" >> "$FIXTURE/calls"
case "$1" in
    status) echo 'Version: 6.6.1-r1';;
    update) [ ! -e "$FIXTURE/update-error" ];;
    --noaction) true;;
    install)
        [ ! -e "$FIXTURE/install-error" ] || exit 1
        mkdir -p "$SYSTEM/usr/share/nx-bpi-connect"
        cp "$FIXTURE/profile" "$SYSTEM/usr/share/nx-bpi-connect/profile.json"
        sha256sum "$FIXTURE/profile" | cut -d' ' -f1 > "$SYSTEM/etc/nx-agent/standalone.sha256"
        touch "$SYSTEM/usr/sbin/nx-bpi-connect" && chmod +x "$SYSTEM/usr/sbin/nx-bpi-connect";;
    *) exit 1;;
esac
""")
        key = b"fixture verification key\n"
        self.pin = hashlib.sha256(key).hexdigest()
        (self.repo / "nx-packages.pub").write_bytes(key)
        (self.repo / "profile").write_bytes(self.profile)
        (self.repo / "Packages.sig").write_bytes(b"fixture signature")
        entries = []
        for name in ("nx-agent", "nx-wireguard-openwrt", "nx-bpi-connect"):
            filename = f"{name}_1.0-r1_aarch64_cortex-a53.ipk"
            inner = {"./usr/share/nx-bpi-connect/profile.json": self.profile} if name == "nx-bpi-connect" else {}
            package = archive_members({"./data.tar.gz": archive_members(inner)})
            (self.repo / filename).write_bytes(package)
            entries.append(f"Package: {name}\nArchitecture: aarch64_cortex-a53\nFilename: {filename}\n"
                           f"SHA256sum: {hashlib.sha256(package).hexdigest()}")
        (self.repo / "Packages.gz").write_bytes(gzip.compress(("\n\n".join(entries) + "\n").encode()))

    def write_command(self, name, script):
        file = self.bin / name
        file.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8")
        file.chmod(0o755)

    def launch(self, *args, base="https://packages.example.org/nx"):
        env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"],
                   FIXTURE=str(self.repo), SYSTEM=str(self.system))
        return subprocess.run(["sh", self.launcher, base, *args], env=env, text=True, capture_output=True)

    def test_persistent_configuration_and_repeat(self):
        args = ["--key-sha256", self.pin, "--profile-sha256", self.profile_hash, "--kernel-version", "6.6.1-r1"]
        result = self.launch(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        before = self.conf.read_bytes()
        self.assertEqual(self.key.read_bytes(), (self.repo / "nx-packages.pub").read_bytes())
        self.assertEqual(self.installed.read_bytes(), self.profile)
        self.assertEqual(self.launch("--key", str(self.repo / "nx-packages.pub")).returncode, 0)
        self.assertEqual(self.conf.read_bytes(), before)
        self.assertIn(b"src/gz nx_connect https://packages.example.org/nx/releases/24.10.8/aarch64_cortex-a53", before)

    def test_refusals_do_not_add_repository_or_key(self):
        for args in (["--key-sha256", "0" * 64], ["--key-sha256", self.pin, "--profile-sha256", "0" * 64],
                     ["--key-sha256", self.pin, "--kernel-version", "wrong"]):
            with self.subTest(args=args):
                self.assertNotEqual(self.launch(*args).returncode, 0)
                self.assertFalse(self.conf.exists())
                self.assertFalse(self.key.exists())
        (self.repo / "bad-signature").touch()
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertFalse(self.conf.exists())
        self.assertFalse(self.key.exists())

    def test_foreign_profile_and_feed_are_preserved(self):
        self.installed.parent.mkdir(parents=True)
        self.installed.write_bytes(b"another controller")
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertFalse(self.conf.exists())
        self.assertEqual(self.installed.read_bytes(), b"another controller")
        self.installed.unlink()
        self.conf.write_text("# user-owned feed\n")
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertEqual(self.conf.read_text(), "# user-owned feed\n")
        self.assertFalse(self.key.exists())

    def test_preflight_rollback_and_repair_after_manager_failure(self):
        (self.repo / "update-error").touch()
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertFalse(self.key.exists())
        self.assertFalse(self.conf.exists())
        (self.repo / "update-error").unlink()
        (self.repo / "install-error").touch()
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertTrue(self.key.exists())
        self.assertTrue(self.conf.exists())
        (self.repo / "install-error").unlink()
        self.assertEqual(self.launch("--key-sha256", self.pin).returncode, 0)

    def test_unsafe_url_or_package_is_rejected(self):
        for base in ("http://example.org/nx", "https://user:pass@example.org/nx", "https://example.org/nx\nother"):
            self.assertNotEqual(self.launch("--key-sha256", self.pin, base=base).returncode, 0)
        next(self.repo.glob("nx-agent_*.ipk")).write_bytes(b"wrong package")
        self.assertNotEqual(self.launch("--key-sha256", self.pin).returncode, 0)
        self.assertFalse(self.conf.exists())
        self.assertFalse(self.key.exists())
