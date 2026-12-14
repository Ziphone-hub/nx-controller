import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
import bpi_delivery as delivery

KIT = ROOT / "engine/bpi-r4-pro-8x-buildkit"
SEEDER = KIT / "package/nx-controller/files/usr/libexec/nx-controller-seed-installation"


class BpiDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.operator = self.work / "operator"
        self.files = self.operator / "installation"
        self.files.mkdir(parents=True)
        ca = b"synthetic ca"
        url = "https://example.invalid:8446"
        self.profile = self.work / "discovery.json"
        self.profile.write_text(json.dumps({"ca_pem": ca.decode(), "controller_url": url}))
        client = b"fixture profile=" + hashlib.sha256(self.profile.read_bytes()).hexdigest().encode()
        grant = "b" * 64
        self.command = runpy.run_path(str(ROOT / "tools/prepare-router-command.py"))["build_command"](
            url, "c" * 40, delivery.sha(ca), grant, delivery.sha(client))
        (self.operator / "router-command.txt").write_text(self.command + "\n")
        (self.files / "ca.pem").write_bytes(ca)
        (self.files / "client.sh").write_bytes(client)
        (self.files / "token.sha256").write_text(delivery.sha(grant.encode()) + "\n", newline="\n")

    def test_removing_the_operator_hides_paired_bpi_images(self):
        from engine import BuildEngine

        engine = BuildEngine(self.work, lambda _: None, lambda _: None)
        output = self.work / "engine/bpi-r4-pro-8x-buildkit/output"
        neutral = output / "openwrt-25.12.6_2026-12-13_nx-source_aaaaaaaaaaaa"
        paired = output / "openwrt-25.12.6_2026-12-14_nx-source_bbbbbbbbbbbb"
        for directory, lock, stamp in ((neutral, {}, 100_000), (paired, {"installation_seed_sha256": "seed"}, 200_000)):
            directory.mkdir(parents=True)
            (directory / "nx-source-lock.json").write_text(json.dumps(lock))
            os.utime(directory, (stamp, stamp))
        with patch.object(engine, "_verified_result", return_value=True), patch("engine.verify_operator", return_value=("seed", "")):
            self.assertEqual(engine.latest_result_directory("bpi-r4-pro-8x", operator_bundle=self.operator), paired)
            self.assertEqual(engine.latest_result_directory("bpi-r4-pro-8x"), neutral)

    def test_operator_selection_validates_command_and_strict_file_list(self):
        pin, line = delivery.verify_operator(self.operator, self.profile)
        self.assertEqual(delivery.fingerprint(delivery.server_files(self.files)), pin)
        self.assertEqual(line, self.command)
        (self.files / "secret").touch()
        with self.assertRaises(ValueError):
            delivery.verify_operator(self.operator, self.profile)
        (self.files / "secret").unlink()
        (self.files / "client.sh").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            delivery.verify_operator(self.operator, self.profile)

    def test_bpi_gui_selects_the_operator_and_passes_it_to_the_build_thread(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("requires PySide6")
        from ui import BuildThread, MainWindow
        app = QApplication.instance() or QApplication([])
        with patch("ui.local_operator", return_value=self.operator), patch.object(MainWindow, "_check_environment"), \
                patch.object(MainWindow, "_latest_result_directory", return_value=None):
            window = MainWindow(ROOT)
            try:
                window.device_combo.setCurrentIndex(window.device_combo.findData("bpi-r4-pro-8x"))
                self.assertEqual(window.build_method.currentData(), "nx-source")
                self.assertFalse(window.operator_path.isHidden())
                with patch("ui.verify_operator", return_value=("unused", self.command)):
                    window.copy_operator.click()
                self.assertEqual(app.clipboard().text(), self.command)
                window.clear_operator.click()
                self.assertFalse(window.operator_path.text())
                self.assertFalse(window.copy_operator.isEnabled())
                self.assertIn("Выберите комплект", window.build_method_hint.text())
                window.device_combo.setCurrentIndex(window.device_combo.findData("netis-nx31"))
                window.device_combo.setCurrentIndex(window.device_combo.findData("bpi-r4-pro-8x"))
                self.assertFalse(window.operator_path.text())
                with patch("ui.QFileDialog.getExistingDirectory", return_value=str(self.operator)), \
                        patch("ui.verify_operator", return_value=("unused", self.command)):
                    window.operator_browse.click()
                self.assertTrue(window.copy_operator.isEnabled())
                self.assertIn("включает выдачу", window.build_method_hint.text())
                with patch("pathlib.Path.is_file", return_value=True), patch.object(BuildThread, "start"):
                    window._start_build()
                self.assertEqual(window.build_thread.operator_bundle, self.operator)
            finally:
                app.clipboard().clear()
                window.close()
                app.processEvents()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux image permissions")
    def test_staging_verification_cleanup_and_unrelated_overlay(self):
        pin, _ = delivery.verify_operator(self.operator, self.profile)
        source = self.work / "openwrt"
        overlay = source / "files" / delivery.SEED
        delivery.stage(source, self.files, pin)
        delivery.verify_image(source / "files", pin)
        delivery.stage(source, self.files, pin)
        (overlay / "client.sh").chmod(0o644)
        with self.assertRaises(ValueError):
            delivery.verify_image(source / "files", pin)
        delivery.stage(source, "", "")
        delivery.verify_image(source / "files", "")
        overlay.mkdir()
        (overlay / "unrelated").touch()
        with self.assertRaises(ValueError):
            delivery.stage(source, self.files, pin)
        self.assertTrue((overlay / "unrelated").is_file())

    @unittest.skipUnless(sys.platform == "linux" and os.getuid() == 0, "requires root-owned test files")
    def test_first_boot_seed_survives_revocation_and_preserves_a_restored_grant(self):
        for restored in (False, True):
            with self.subTest(restored=restored):
                state = self.work / str(restored)
                state.mkdir()
                active = state / "installation"
                if restored:
                    shutil.copytree(self.files, active)
                    (active / "client.sh").write_bytes(b"restored from SSD")
                script = SEEDER.read_text().replace("/rom/usr/share/nx-controller/installation-seed", str(self.files))
                script = script.replace("/etc/nx-controller", str(state)).replace("/var/lock/", str(self.work) + "/")
                uci = self.work / "uci"
                uci.write_text("#!/bin/sh\necho 1\n")
                uci.chmod(0o700)
                def boot():
                    subprocess.run(["busybox", "ash", "-c", script], check=True,
                                   env=os.environ | {"PATH": str(self.work) + ":" + os.environ["PATH"]})
                boot()
                self.assertFalse((state / "installation-initialized").exists())
                self.assertEqual(active.exists(), restored)
                (state / "nx.db").write_bytes(b"SSD published")
                boot()
                self.assertEqual((active / "client.sh").read_bytes(),
                                 b"restored from SSD" if restored else (self.files / "client.sh").read_bytes())
                self.assertEqual(stat.S_IMODE(active.stat().st_mode), 0o700)
                self.assertEqual((state / "installation-initialized").read_bytes(), b"done\n")
                (active / "token.sha256").unlink()
                boot()
                self.assertFalse((active / "token.sha256").exists())
                shutil.rmtree(active)
                boot()
                self.assertFalse(active.exists())
