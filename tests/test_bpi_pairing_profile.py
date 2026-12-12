import base64
import hashlib
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ENGINE = Path(__file__).resolve().parents[1] / "engine"
STAGER = ENGINE / "bpi-r4-pro-8x-buildkit/stage-pairing-profile.sh"
VALIDATOR = ENGINE / "netis-nx31-buildkit/validate-enrollment-profile.py"
RELPATH = Path("usr/share/nx-controller/bpi-public-discovery.json")


@unittest.skipUnless(sys.platform == "linux" and shutil.which("openssl"), "requires Linux with OpenSSL")
class BPIPairingProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as work:
            pem = Path(work) / "ca.pem"
            subprocess.run(
                ["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
                 "-subj", "/CN=BPI pairing test CA", "-keyout", f"{work}/ca.key",
                 "-out", str(pem)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            cls.certificate = pem.read_text()

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.source = self.work / "openwrt"
        self.overlay = self.source / "files" / RELPATH
        self.assembled = self.work / "assembled" / RELPATH
        self.profile = {
            "version": 1,
            "controller_url": "https://198.51.100.8:8446",
            "endpoint": "198.51.100.8:51820",
            "server_key": base64.b64encode(b"1" * 32).decode(),
            "ca_pem": self.certificate,
        }

    def write_profile(self, name, **updates):
        path = self.work / name
        path.write_text(json.dumps(self.profile | updates), encoding="utf-8")
        return path

    def run_stager(self, commands, profile=""):
        return subprocess.run(
            ["bash", "-euc", 'source "$1"; shift; ' + commands, "pairing-test", str(STAGER),
             str(self.source), str(self.work), str(VALIDATOR), str(profile), str(self.assembled)],
            text=True, capture_output=True,
        )

    def test_exact_profile_and_hash(self):
        profile = self.write_profile("public.json")
        result = self.run_stager(
            'stage_bpi_pairing_profile "$1" "$2" "$3" "$4"; '
            'install -D -m 0644 "$BPI_PAIRING_PROFILE_OVERLAY" "$5"; '
            'verify_bpi_pairing_profile "${5%/$BPI_PAIRING_PROFILE_IMAGE_PATH}"; '
            'cleanup_bpi_pairing_profile',
            profile,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), hashlib.sha256(profile.read_bytes()).hexdigest())
        self.assertEqual(self.assembled.read_bytes(), profile.read_bytes())
        self.assertEqual(stat.S_IMODE(self.assembled.stat().st_mode), 0o644)
        self.assertFalse(self.overlay.exists())

    def test_interrupted_overlay_is_replaced_and_cleared_on_unpaired_run(self):
        old = self.write_profile("old.json")
        updated = self.write_profile("updated.json", endpoint="198.51.100.9:51820")
        command = 'stage_bpi_pairing_profile "$1" "$2" "$3" "$4"'
        for profile in (old, updated):
            result = self.run_stager(command, profile)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.overlay.read_bytes(), profile.read_bytes())
        result = self.run_stager(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.overlay.exists())

    def test_private_or_corrupt_content_is_rejected(self):
        command = 'stage_bpi_pairing_profile "$1" "$2" "$3" "$4"'
        invalid = self.write_profile("unexpected-field.json", token="not-for-an-image")
        result = self.run_stager(command, invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("not-for-an-image", result.stderr)
        self.assertFalse(self.overlay.exists())

        valid = self.write_profile("public.json")
        result = self.run_stager(
            command + '; mkdir -p -- "${5%/*}"; printf bad > "$5"; chmod 644 "$5"; '
            'verify_bpi_pairing_profile "${5%/$BPI_PAIRING_PROFILE_IMAGE_PATH}"',
            valid,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("assembled BPI pairing profile differs", result.stderr)
