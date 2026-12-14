import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from nx_console_command import launcher_digest, router_console_command

try:
    from PySide6.QtWidgets import QApplication, QDialog, QLineEdit, QPlainTextEdit, QPushButton
    from ui import MainWindow
except ImportError:
    QApplication = None


URL = "https://packages.example.org/me/install-my-nx-connect.sh"


class RouterConsoleTests(unittest.TestCase):
    def setUp(self):
        files = tempfile.TemporaryDirectory()
        self.addCleanup(files.cleanup)
        self.directory = Path(files.name)
        self.script = self.directory / "install-my-nx-connect.sh"
        self.script.write_bytes(b'printf installed > "$NX_TEST_MARKER"\n')
        self.digest = hashlib.sha256(self.script.read_bytes()).hexdigest()
        self.sidecar = self.directory / (self.script.name + ".sha256")
        self.sidecar.write_text(f"{self.digest}  {self.script.name}\n", encoding="ascii")

    def test_digest_matches_exact_nonempty_installer(self):
        self.assertEqual(launcher_digest(self.directory), self.digest)
        self.sidecar.write_text(f"{self.digest}  another.sh\n", encoding="ascii")
        with self.assertRaises(ValueError):
            launcher_digest(self.directory)
        self.sidecar.write_text(f"{self.digest}  {self.script.name}\n", encoding="ascii")
        self.script.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            launcher_digest(self.directory)
        self.script.unlink()
        with self.assertRaises(OSError):
            launcher_digest(self.directory)

    def test_url_and_hash_validation(self):
        for url in (
            "http://host/installer.sh", "https://user:pass@host/path", "https://host/path?token=x",
            "https://host/path#token", "https://host/path%0aevil", "https://host/new\nline",
            "https://host/with space", "https://host:65536/path", "https://host/", "relative",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                router_console_command(url, self.digest)
        with self.assertRaises(ValueError):
            router_console_command(URL, "x" * 64)
        odd_url = "https://[::1]:8443/me's/$(touch)/x.sh"
        line = router_console_command(odd_url, self.digest)
        self.assertIn(shlex.quote(odd_url), line)
        self.assertEqual(line.splitlines(), [line])

    @unittest.skipUnless(os.name == "posix", "requires a POSIX shell and utilities")
    def test_executes_only_verified_download_and_cleans_up(self):
        downloader = self.directory / "wget"
        downloader.write_text(
            '#!/bin/sh\nprintf "%s" "$2" > "$NX_TEST_TEMPFILE"\n'
            'stat -c %a "$2" > "$NX_TEST_MODE"\ncp "$NX_TEST_PAYLOAD" "$2"\n',
            encoding="ascii",
        )
        downloader.chmod(0o700)
        marker = self.directory / "marker"
        tempfile_log = self.directory / "tempfile"
        mode_log = self.directory / "mode"
        env = dict(os.environ, PATH=str(self.directory) + os.pathsep + os.environ["PATH"],
                   NX_TEST_PAYLOAD=str(self.script), NX_TEST_MARKER=str(marker),
                   NX_TEST_TEMPFILE=str(tempfile_log), NX_TEST_MODE=str(mode_log))
        line = router_console_command(URL, self.digest)
        run = subprocess.run(["sh", "-c", line], env=env, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(marker.read_bytes(), b"installed")
        self.assertEqual(mode_log.read_text().strip(), "600")
        self.assertFalse(Path(tempfile_log.read_text()).exists())
        marker.unlink()
        self.script.write_bytes(b'printf tampered > "$NX_TEST_MARKER"\n')
        run = subprocess.run(["sh", "-c", line], env=env, capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(marker.exists())
        self.assertFalse(Path(tempfile_log.read_text()).exists())

    @unittest.skipIf(QApplication is None, "requires Qt for the Windows builder")
    def test_dialog_only_for_ready_result_copies_validated_command(self):
        app = QApplication.instance() or QApplication([])
        with patch.object(MainWindow, "_check_environment"), patch.object(MainWindow, "_latest_result_directory", return_value=None):
            window = MainWindow(ROOT)
            try:
                window.build_method.setCurrentIndex(window.build_method.findData("nx-connect"))
                self.assertTrue(window.console_command.isHidden())
                window._set_latest_output(self.directory)
                self.assertFalse(window.console_command.isHidden())

                def exercise_dialog(dialog):
                    address = dialog.findChild(QLineEdit, "installerUrl")
                    output = dialog.findChild(QPlainTextEdit, "routerCommand")
                    copy = dialog.findChild(QPushButton, "copyCommand")
                    self.assertFalse(copy.isEnabled())
                    address.setText(URL + "?token=private")
                    self.assertEqual(output.toPlainText(), "")
                    self.assertFalse(copy.isEnabled())
                    address.setText(URL)
                    self.assertTrue(copy.isEnabled())
                    self.assertEqual(output.toPlainText(), router_console_command(URL, self.digest))
                    copy.click()

                with patch.object(QDialog, "exec", exercise_dialog), patch.object(QApplication, "clipboard") as clipboard:
                    window.console_command.click()
                    clipboard.return_value.setText.assert_called_once_with(router_console_command(URL, self.digest))
                window._set_latest_output(None)
                self.assertTrue(window.console_command.isHidden())
            finally:
                window.close()
                app.processEvents()
