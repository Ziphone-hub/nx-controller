import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


TOOLS = Path(__file__).resolve().parents[1] / "tools"
bundle = runpy.run_path(str(TOOLS / "bundle-filogic-packages.py"))["bundle"]
solve = runpy.run_path(str(TOOLS / "filogic-offline.py"))["solve"]


class OfflineBundleTests(unittest.TestCase):
    def test_only_release_metadata_is_in_the_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            inputs = directory / "ipk"
            repo = inputs / "packages"
            repo.mkdir(parents=True)
            (inputs / "nx-packages.pub").write_bytes(b"test public key")
            (inputs / "profile.sha256").write_text("a" * 64 + "\n")
            (repo / "kernel.version").write_text("6.6.1~test-r1\n")
            (repo / "test_1_all.ipk").write_bytes(b"test package")
            report = directory / "report.json"
            report.write_text(json.dumps({"format": "ipk", "version": "24.10.8",
                                          "sdk": {"path": "private-dir", "sha256": "a"},
                                          "rootfs": {"path": "private-dir"}, "go": {"binary": "private-dir"},
                                          "operator_profile_path": "private-dir"}))
            output = bundle(directory, "ipk", "24.10.8", report, inputs)
            self.assertEqual(output.with_name(output.name + ".sha256").read_text(),
                             f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output.name}\n")
            with tarfile.open(output) as archive:
                details = archive.extractfile("nx-bpi-connect/versions.json").read()
                self.assertNotIn(b"private-dir", details)
                self.assertEqual(json.loads(details)["packages"], ["test_1_all.ipk"])
                self.assertEqual(archive.extractfile("nx-bpi-connect/packages/test_1_all.ipk").read(), b"test package")
            (repo / "profile.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "Unexpected offline repository file"):
                bundle(directory, "ipk", "24.10.8", report, inputs)

    def test_incompatible_dependency_is_distinct_from_download_or_trust_failure(self):
        for msg, exc in (("cannot find dependency x", SystemExit), ("no such package; UNTRUSTED signature", subprocess.CalledProcessError),
                         ("failed to download x", subprocess.CalledProcessError)):
            with self.subTest(message=msg), patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", msg)):
                with self.assertRaises(exc):
                    solve("unused")


if __name__ == "__main__":
    unittest.main()
