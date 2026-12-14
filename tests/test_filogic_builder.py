import hashlib
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication, QMessageBox
except ImportError:
    QApplication = None

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
from engine import BuildEngine


class FilogicBuilderTests(unittest.TestCase):
    def test_only_requested_verified_archives_are_published(self):
        with tempfile.TemporaryDirectory(prefix="NX test $") as base:
            root = Path(base)
            (root / "tools").mkdir()
            (root / "tools/build-filogic-release.sh").touch()
            profile = root / "selected profile.json"
            profile.write_bytes(b"synthetic public profile")
            engine = BuildEngine(root, lambda _: None, lambda _: None)
            complete = False

            def runner(exe, distro, command, **options):
                self.assertEqual(options["user"], engine.BUILDER_USER)
                exec_, bash, script, package_format, snapshot, output = shlex.split(command)
                self.assertEqual((exec_, bash, package_format), ("exec", "bash", "both"))
                self.assertEqual(Path(script), root / "tools/build-filogic-release.sh")
                self.assertEqual(Path(snapshot).read_bytes(), profile.read_bytes())
                web = Path(output) / "LuCI"
                web.mkdir()
                (web / "README-RU.md").touch()
                (Path(output) / "install-nx-connect.sh").touch()
                personal = Path(output) / "install-my-nx-connect.sh"
                cmd = Path(output) / "nx-connect.cmd"
                cmd.write_bytes(b"fixture command")
                cmd.with_suffix(".cmd.sha256").write_text(f"{hashlib.sha256(cmd.read_bytes()).hexdigest()}  nx-connect.cmd\n")
                personal.write_bytes(b"fixture launcher")
                (Path(output) / (personal.name + ".sha256")).write_text(
                    f"{hashlib.sha256(personal.read_bytes()).hexdigest()}  {personal.name}\n"
                )
                key = b"-----BEGIN PUBLIC KEY-----\nfixture\n-----END PUBLIC KEY-----\n"
                (web / ("nx-connect-" + hashlib.sha256(key).hexdigest()[:16] + ".pem")).write_bytes(key)
                for version, fmt in (("24.10.8", "IPK"), ("25.12.6", "APK")):
                    feed = Path(output) / "Repository/releases" / version / "aarch64_cortex-a53"
                    feed.mkdir(parents=True)
                    for entry in (("Packages.gz", "Packages.sig", "nx-packages.pub") if fmt == "IPK" else ("packages.adb", "nx-local-apk.pem")):
                        (feed / entry).touch()
                    for component in ("nx-agent", "nx-wireguard-openwrt", "nx-bpi-connect"):
                        (feed / (component + "." + fmt.lower())).touch()
                    name = f"NX-BPI-Connect-{version}-{fmt}.tar.gz"
                    digest = hashlib.sha256(name.encode()).hexdigest()
                    (Path(output) / name).write_bytes(name.encode())
                    (Path(output) / (name + ".sha256")).write_text(
                        f"{digest}  {name}\n"
                    )
                    package = web / f"NX-Connect-LuCI-{version}.{fmt.lower()}"
                    package.write_bytes(name.encode())
                    (web / (package.name + ".sha256")).write_text(
                        f"{digest if complete or fmt == 'IPK' else '0' * 64}  {package.name}\n"
                    )
                return 0, ["example build"]

            with patch("engine.runpy.run_path", return_value={"MAX_PROFILE_SIZE": 32768,
                       "validate_profile": lambda data, now, discovery: None}), \
                    patch.object(engine, "prepare_wsl", return_value=(True, "")), \
                    patch.object(engine, "_wsl_exe", return_value="wsl.exe"), \
                    patch.object(engine, "_wsl_path", side_effect=lambda exe, distro, path: str(path)), \
                    patch.object(engine, "_stream_wsl_command", side_effect=runner):
                detail = "NX Connect release check failed: SDK defconfig failed"
                with patch.object(engine, "_stream_wsl_command", return_value=(1, [detail, "BUILD_EXIT_CODE=1"])):
                    success, message = engine.build_filogic_packages("both", profile)
                self.assertFalse(success)
                self.assertIn(detail, message)
                journal, = (root / "logs/builds").glob("*.log")
                self.assertIn(detail, journal.read_text(encoding="utf-8"))
                self.assertFalse(engine.build_filogic_packages("both", profile)[0])
                self.assertIsNone(engine.result_directory)
                self.assertEqual(list(engine.filogic_output.iterdir()), [])
                complete = True
                self.assertTrue(engine.build_filogic_packages("both", profile)[0])
            self.assertEqual(engine.latest_filogic_directory("both", profile), engine.result_directory)
            self.assertTrue((engine.result_directory / "build.log").is_file())
            web_key, = (engine.result_directory / "LuCI").glob("*.pem")
            web_key.rename(web_key.with_name("different-owner.pem"))
            self.assertIsNone(engine.latest_filogic_directory("both", profile))
            web_key.with_name("different-owner.pem").rename(web_key)
            command = engine.result_directory / "nx-connect.cmd"
            command.unlink()
            self.assertIsNone(engine.latest_filogic_directory("both", profile))
            command.with_suffix(".cmd.sha256").unlink()
            self.assertEqual(engine.latest_filogic_directory("both", profile), engine.result_directory)
            self.assertFalse(engine._verified_filogic_packages(engine.result_directory, "both", require_windows_command=True))
            profile.write_bytes(b"a different profile")
            self.assertIsNone(engine.latest_filogic_directory("both", profile))

    @unittest.skipIf(QApplication is None, "requires the PySide6 GUI environment")
    def test_build_button_routes_local_profile_and_format_to_the_package_engine(self):
        from ui import BuildThread, MainWindow

        app = QApplication.instance() or QApplication([])
        with patch.object(MainWindow, "_check_environment"), patch.object(MainWindow, "_latest_result_directory", return_value=None):
            window = MainWindow(ROOT)
            try:
                window.build_method.setCurrentIndex(window.build_method.findData("nx-connect"))
                window.package_format.setCurrentIndex(window.package_format.findData("apk"))
                selected_profile = Path(__file__)
                window.connect_profile.setText(str(selected_profile))
                self.assertIn("NX Connect", window.build_button.text())
                with patch.object(BuildThread, "start"):
                    window.build_button.click()
                worker = window.build_thread
                self.assertIsNone(worker.wifi_psk)
                with patch.object(BuildEngine, "build_filogic_packages", return_value=(True, "ready")) as build, \
                        patch.object(QMessageBox, "information"):
                    worker.run()
                build.assert_called_once_with("apk", selected_profile)
                self.assertIsNone(window.job)
                window.device_combo.setCurrentIndex(window.device_combo.findData("bpi-r4-pro-8x"))
                self.assertEqual(window.build_method.findData("nx-connect"), -1)
            finally:
                window.close()
                app.processEvents()
