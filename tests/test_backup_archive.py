import io
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path


NORMALIZER = Path(__file__).resolve().parents[1] / "engine/netis-nx31-buildkit/validate-backup.py"
sanitize = runpy.run_path(str(NORMALIZER))["sanitize"]


class BackupArchiveTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "input.tar.gz"
        self.output = self.root / "output.tar.gz"

    def test_strips_system_modes_and_keeps_private_state(self):
        with tarfile.open(self.source, "w:gz") as archive:
            for name in (".", "./etc", "./etc/config", "./etc/nx-agent"):
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o700 if name != "./etc/nx-agent" else 0o755
                archive.addfile(entry)
            for name in ("./etc/config/network", "./etc/nx-agent/wireguard.key"):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o600
                entry.size = 3
                archive.addfile(entry, io.BytesIO(b"abc"))

        sanitize(self.source, self.output)

        with self.output.open("rb") as stream:
            self.assertEqual(stream.read(4), bytes.fromhex("1f8b0800"))
        with tarfile.open(self.output, "r:gz") as archive:
            self.assertEqual(archive.getnames(), ["etc/config/network", "etc/nx-agent", "etc/nx-agent/wireguard.key"])
            self.assertEqual(archive.getmember("etc/config/network").mode, 0o600)
            self.assertEqual(archive.getmember("etc/nx-agent").mode, 0o700)
            self.assertEqual(archive.getmember("etc/nx-agent/wireguard.key").mode, 0o600)

    def test_invalid_archive_preserves_previous_selection(self):
        self.output.write_bytes(b"previous selection")
        with tarfile.open(self.source, "w:gz") as archive:
            for name in ("etc/config/network", "etc/rc.d/rejected"):
                entry = tarfile.TarInfo(name)
                entry.size = 3
                archive.addfile(entry, io.BytesIO(b"abc"))

        with self.assertRaises(ValueError):
            sanitize(self.source, self.output)

        self.assertEqual(self.output.read_bytes(), b"previous selection")
        self.assertEqual(sorted(self.root.iterdir()), [self.source, self.output])
