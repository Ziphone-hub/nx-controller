import importlib.util
from pathlib import Path
import unittest
import urllib.error


path = Path(__file__).resolve().parents[1] / "tools/filogic-release.py"
spec = importlib.util.spec_from_file_location("filogic_release", path)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class FilogicReleaseTests(unittest.TestCase):
    def test_select_latest_stable_patch_numerically_within_package_series(self):
        index = "".join(f'<a href="{v}/">release</a>' for v in
                        ["25.12.6", "25.12.10", "25.12.11-rc1", "24.10.8", "snapshots"])
        self.assertEqual(release.versions(index, "25.12"), ["25.12.10", "25.12.6"])
        self.assertEqual(release.versions(index, "24.10"), ["24.10.8"])

    def test_missing_target_uses_reviewed_release(self):
        attempted = []

        def inspect(version):
            attempted.append(version)
            if version == "25.12.11":
                raise release.MissingTarget("no Filogic SDK")
            return {"version": version}

        info, reason = release.select_release("apk", ["25.12.11", "25.12.10", "25.12.6"], inspect)
        self.assertEqual(attempted, ["25.12.11", "25.12.6"])
        self.assertEqual(info["version"], "25.12.6")
        self.assertEqual(reason, "no Filogic SDK")

    def test_authentication_and_network_failures_are_fatal(self):
        for error in (ValueError("Invalid signed metadata"), urllib.error.URLError("timeout")):
            with self.subTest(error=error):
                def inspect(_):
                    raise error
                with self.assertRaises(type(error)):
                    release.select_release("ipk", ["24.10.9", "24.10.8"], inspect)

    def test_missing_reviewed_target_fails(self):
        def inspect(_):
            raise release.MissingTarget("target removed")
        with self.assertRaisesRegex(release.MissingTarget, "target removed"):
            release.select_release("ipk", ["24.10.8"], inspect)

    def test_explicit_baseline_is_still_checked_and_cannot_use_an_unpublished_release(self):
        checked = []
        def inspect(version):
            checked.append(version)
            return version
        chosen, reason = release.select_release("ipk", ["24.10.9", "24.10.8"], inspect, baseline=True)
        self.assertEqual(chosen, "24.10.8")
        self.assertIn("dependency", reason)
        self.assertEqual(checked, ["24.10.8"])
        with self.assertRaises(release.MissingTarget):
            release.select_release("ipk", ["24.10.9"], inspect, baseline=True)


if __name__ == "__main__":
    unittest.main()
