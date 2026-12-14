import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("filogic_luci", ROOT / "tools/filogic-luci.py")
luci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(luci)


class LuCIPackageTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.base = Path(workspace.name)

    def archive(self, *, changed=False, extra=None):
        info = {"format": "ipk", "version": "24.10.8", "target": "mediatek/filogic",
                "architecture": "aarch64_cortex-a53", "checked_at": "2026-01-02T03:04:05Z"}
        files = {"versions.json": json.dumps(info).encode(), "ipk.release": b"24.10.8\n",
                 "install.sh": b"#!/bin/sh\n", "packages/kernel.version": b"test-kernel\n"}
        files["SHA256SUMS"] = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()).encode()
        if changed:
            files["install.sh"] += b"false\n"
        if extra:
            files[extra] = b"unexpected"
        archive = self.base / "input.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            for name, data in files.items():
                entry = tarfile.TarInfo("nx-bpi-connect/" + name)
                entry.size = len(data)
                output.addfile(entry, io.BytesIO(data))
        return archive

    def test_native_ipk_metadata_and_permissions(self):
        package = luci.build_ipk(self.archive(), self.base / "result")
        self.assertEqual(package.name, "NX-Connect-LuCI-24.10.8.ipk")
        with tarfile.open(package) as top:
            self.assertEqual(top.extractfile("./debian-binary").read(), b"2.0\n")
            with tarfile.open(fileobj=top.extractfile("./control.tar.gz")) as control:
                self.assertIn(b"Version: 24.10.8.20260102.030405-r1", control.extractfile("./control").read())
                for script in ("preinst", "postinst", "prerm", "postrm"):
                    self.assertEqual(control.getmember("./" + script).mode, 0o755)
                for script in ("preinst", "postinst"):
                    self.assertNotIn(b"opkg ", control.extractfile("./" + script).read())
            with tarfile.open(fileobj=top.extractfile("./data.tar.gz")) as data:
                self.assertEqual(data.getmember("./" + luci.PAYLOAD).mode, 0o700)
                self.assertEqual(data.getmember("./" + luci.PAYLOAD + "/install.sh").mode, 0o600)
                for path, mode in luci.CONTENT.values():
                    self.assertEqual(data.getmember("./" + path).mode, mode)
                acl = json.load(data.extractfile("./" + luci.CONTENT["install-acl.json"][0]))
                self.assertEqual(acl[luci.PACKAGE_NAME]["write"], {"ubus": {"nx-connect-install": ["install"]}})

    def test_rejects_modified_or_escaping_archive(self):
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            luci.prepare_payload(self.archive(changed=True), self.base / "changed")
        with self.assertRaisesRegex(ValueError, "Unexpected offline archive member"):
            luci.prepare_payload(self.archive(extra="../escape"), self.base / "escape")
        self.assertFalse((self.base / "escape" / luci.BASE / "escape").exists())


@unittest.skipUnless(os.name == "posix" and shutil.which("flock"), "Linux shell and flock required")
class LuCIWorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.state = self.base / "state"
        self.run = self.base / "run"
        self.run.mkdir()
        self.state.mkdir()
        (self.state / "state").write_text("pending\n")
        (self.run / "queued").write_text("1")
        (self.base / "tmp-kib").write_text("1\n")
        self.bundle_id = self.base / "bundle-id"
        self.bundle_id.write_text("test-first-bundle\n")
        self.client = self.base / "fake-client"
        self.client.touch()
        self.client.chmod(0o755)
        self.bundle_script = self.base / "install.sh"
        self.worker = self.base / "worker"
        self.jshn = self.base / "jshn.sh"
        self.jshn.write_text("json_init() { :; }; json_add_string() { [ \"$1\" != state ] || printf '%s' \"$2\"; }; json_dump() { :; };\n")
        code = (luci.TEMPLATES / "install-worker").read_text()
        for path, target in {"/var/run/nx-connect-install": self.run, "/etc/nx-connect-install": self.state,
                             "/usr/share/nx-connect-install/payload": self.base, "/usr/sbin/nx-bpi-connect": self.client,
                             "/usr/share/nx-connect-install/tmp-kib": self.base / "tmp-kib",
                             "/usr/share/nx-connect-install/bundle-id": self.bundle_id,
                             "/usr/share/libubox/jshn.sh": self.jshn}.items():
            code = code.replace(path, str(target))
        self.worker.write_text(code)

    def call(self, operation):
        return subprocess.check_output(["sh", self.worker, operation], text=True)

    def test_error_even_if_client_binary_already_present(self):
        self.bundle_script.write_text("echo 'version mismatch'; exit 1\n")
        self.call("worker")
        self.assertEqual((self.state / "state").read_text().split(), ["error", "test-first-bundle"])
        self.assertEqual(self.call("status"), "error")
        self.assertIn("version mismatch", (self.run / "log").read_text())

    def test_duplicate_worker_and_interrupted_retry(self):
        calls = self.base / "calls"
        self.bundle_script.write_text(f"echo started >> {calls}\nsleep 30\n")
        job = subprocess.Popen(["sh", self.worker, "worker"], start_new_session=True)
        try:
            for _ in range(100):
                if calls.exists():
                    break
                time.sleep(0.02)
            self.assertTrue(calls.exists())
            self.assertEqual(self.call("status"), "running")
            self.call("worker")
            self.assertEqual(calls.read_text(), "started\n")
        finally:
            os.killpg(job.pid, signal.SIGKILL)
            job.wait(5)
        self.assertEqual(self.call("status"), "interrupted")
        self.bundle_script.write_text("exit 0\n")
        (self.run / "queued").write_text("1")
        self.call("worker")
        self.assertEqual(self.call("status"), "installed")

    def test_completed_state_is_bound_to_the_actual_payload(self):
        self.bundle_script.write_text("exit 0\n")
        self.call("worker")
        self.assertEqual(self.call("status"), "installed")
        self.bundle_id.write_text("another-bundle\n")
        self.assertEqual(self.call("status"), "idle")
        (self.state / "state").write_text("installed\n")
        self.assertEqual(self.call("status"), "idle")


if __name__ == "__main__":
    unittest.main()
