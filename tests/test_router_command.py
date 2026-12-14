import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/prepare-router-command.py"))


class PrepareRouterCommandTests(unittest.TestCase):
    def test_operator_and_server_outputs_are_separate_and_tied_to_one_build(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            profile = root / "profile.json"
            profile.write_text(json.dumps({"ca_pem": "test CA", "controller_url": "https://example.invalid:8446"}))
            profile_pin = hashlib.sha256(profile.read_bytes()).hexdigest()
            payload = root / "install-my-nx-connect.sh"
            payload.write_text("#!/bin/sh\n# profile=" + profile_pin + "\n")
            pin = hashlib.sha256(payload.read_bytes()).hexdigest()
            checksum = payload.with_name(payload.name + ".sha256")
            checksum.write_text(pin + "  " + payload.name)
            destination = root / "private"
            with patch("ssl.PEM_cert_to_DER_cert", return_value=b"synthetic"):
                MODULE["prepare"](profile, payload, "a" * 40, destination)
                with self.assertRaises(FileExistsError):
                    MODULE["prepare"](profile, payload, "a" * 40, destination)
                checksum.write_text("invalid")
                with self.assertRaises(ValueError):
                    MODULE["prepare"](profile, payload, "a" * 40, root / "bad-output")
            line, = (destination / "router-command.txt").read_text().splitlines()
            self.assertLess(len(line), 512)
            self.assertIn("/" + "a" * 40 + "/install-router.sh", line)
            grant = line.split()[-2]
            server = destination / "installation"
            self.assertEqual((server / "token.sha256").read_text().strip(), hashlib.sha256(grant.encode()).hexdigest())
            self.assertEqual((server / "client.sh").read_bytes(), payload.read_bytes())
            self.assertEqual(set(p.name for p in server.iterdir()), {"client.sh", "ca.pem", "token.sha256"})
            self.assertTrue(all(grant.encode() not in p.read_bytes() for p in server.iterdir()))
            self.assertFalse((root / "bad-output").exists())
