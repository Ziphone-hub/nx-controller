import base64
import hashlib
import io
from pathlib import Path
import runpy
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

    def test_extra_file_is_never_embedded(self):
        (self.feed / "private.key").write_text("fixture")
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            GENERATOR["generate"](self.repo, self.output, self.args)
        self.assertFalse(self.output.exists())
