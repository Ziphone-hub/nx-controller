import base64
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/filogic-feed.py"))
build = MODULE["build"]
ARCH = MODULE["ARCH"]
CLIENTS = MODULE["CLIENTS"]


class FeedBuilderTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.inputs = root / "inputs"
        self.keys = root / "private"
        self.output = root / "export"
        self.sdk = root / "sdk"
        self.report = root / "release.json"
        for directory in (self.inputs, self.keys, self.sdk):
            directory.mkdir()
        self.release = "24.10.8"
        self.report.write_text(json.dumps({"format": "ipk", "version": self.release, "architecture": ARCH,
                                           "target": "mediatek/filogic", "sdk": {"path": str(self.sdk)}}))
        public = b"untrusted comment: unit test\n" + base64.b64encode(b"Ed" + bytes(40)) + b"\n"
        for directory in (self.inputs, self.keys):
            (directory / "nx-packages.pub").write_bytes(public)
        (self.inputs / "not-for-export.json").write_text("local input")
        (self.keys / "nx-local-ipk").write_text("local signing file")
        (self.inputs / "Packages.sig").write_bytes(b"synthetic signature")
        records = []
        self.names = set()
        for name in sorted(CLIENTS):
            data = ("test package " + name).encode()
            filename = f"{name}_1.0-r1_{ARCH}.ipk"
            self.names.add(filename)
            (self.inputs / filename).write_bytes(data)
            records.append(f"Package: {name}\nVersion: 1.0-r1\nFilename: {filename}\nArchitecture: {ARCH}\n"
                           f"SHA256sum: {hashlib.sha256(data).hexdigest()}")
        self.index = "\n\n".join(records) + "\n"
        self.write_index(self.index)

    def write_index(self, index):
        (self.inputs / "Packages.gz").write_bytes(gzip.compress(index.encode()))

    def test_signed_plain_index_exactly_matches_export(self):
        with patch("subprocess.run") as usign:
            target = build(self.report, self.inputs, self.output, self.keys)
        self.assertEqual(target, self.output / "releases" / self.release / ARCH)
        self.assertEqual(usign.call_args.kwargs["input"], self.index.encode())
        self.assertTrue(usign.call_args.kwargs["check"])
        self.assertEqual({p.name for p in target.iterdir()},
                         self.names | {"nx-packages.pub", "Packages.gz", "Packages.sig"})
        with self.assertRaisesRegex(ValueError, "already exists"):
            build(self.report, self.inputs, self.output, self.keys)

    def test_rejects_tampered_package_before_export(self):
        (self.inputs / sorted(self.names)[0]).write_bytes(b"damaged")
        with patch("subprocess.run"), self.assertRaisesRegex(ValueError, "checksum mismatch"):
            build(self.report, self.inputs, self.output, self.keys)
        self.assertFalse(any(f.is_file() for f in self.output.rglob("*")))

    def test_rejects_extra_controls_and_foreign_paths(self):
        for old, new in (("Package: nx-agent", "Package: foreign"),
                         ("Filename: nx-agent_", "Filename: ../nx-agent_"),
                         ("Architecture: " + ARCH, "Architecture: all")):
            with self.subTest(field=old):
                self.write_index(self.index.replace(old, new))
                with patch("subprocess.run"), self.assertRaises(ValueError):
                    build(self.report, self.inputs, self.output, self.keys)
                self.assertFalse(any(f.is_file() for f in self.output.rglob("*")))

    def test_rejects_extra_data_in_public_key_file(self):
        for directory in (self.inputs, self.keys):
            with (directory / "nx-packages.pub").open("ab") as stream:
                stream.write(b"unexpected extra data\n")
        with self.assertRaisesRegex(ValueError, "single public"):
            build(self.report, self.inputs, self.output, self.keys)
        self.assertFalse(any(f.is_file() for f in self.output.rglob("*")))


if __name__ == "__main__":
    unittest.main()
