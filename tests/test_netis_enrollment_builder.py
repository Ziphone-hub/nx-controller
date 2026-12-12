import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


KIT = Path(__file__).resolve().parents[1] / "engine/netis-nx31-buildkit"
VALIDATOR = KIT / "validate-enrollment-profile.py"
PUBLIC_FIELDS = {"version", "controller_url", "endpoint", "server_key", "ca_pem"}
FIXTURE_WIFI_PSK = hashlib.sha256(b"test-only Netis Wi-Fi identity").hexdigest().encode()


@unittest.skipUnless(sys.platform == "linux", "requires the Linux builder shell")
class NetisStaticConfigurationTests(unittest.TestCase):
    def test_build_entrypoints_validate_factory_radio_file(self):
        for mode, source in (("imagebuilder", "0"), ("source", "1")):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    ["sh", str(KIT / "check-config.sh"), mode],
                    env=os.environ | {
                        "NX_CONTROLLER_SOURCE": source,
                        "NX_CONTROLLER_OPENWRT_VERSION": "25.12.6",
                    },
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"Static kit validation passed.", result.stdout)

    def test_factory_validation_detects_missing_radio_definition(self):
        with tempfile.TemporaryDirectory() as work:
            kit = Path(work)
            shutil.copytree(KIT / "overlay", kit / "overlay")
            for name in ("check-config.sh", "check-firstboot.py", "check-package-list.py",
                         "packages.txt", "versions.conf"):
                shutil.copyfile(KIT / name, kit / name)
            wireless = kit / "overlay/etc/config/wireless"
            wireless.write_text(wireless.read_text().replace("config wifi-device 'radio0'",
                                                            "config wifi-device 'missing'"))
            result = subprocess.run(["sh", str(kit / "check-config.sh"), "imagebuilder"],
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"config wifi-device 'radio0'", result.stderr)


@unittest.skipUnless(sys.platform == "linux" and shutil.which("openssl"), "requires WSL or Linux with OpenSSL")
class NetisEnrollmentBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            pem = Path(directory) / "ca.pem"
            subprocess.run(
                ["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                 "-days", "1", "-subj", "/CN=NX test CA", "-keyout", f"{directory}/ca.key",
                 "-out", str(pem)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            cls.certificate = pem.read_text()

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.profile = {
            "version": 1,
            "wan_mac": "02:01:02:03:04:05",
            "controller_url": "https://10.250.0.1:8445",
            "endpoint": "198.51.100.8:51820",
            "server_key": base64.b64encode(bytes([1]) * 32).decode(),
            "wireguard_key": base64.b64encode(bytes([2]) * 32).decode(),
            "token": base64.urlsafe_b64encode(bytes([3]) * 32).decode().rstrip("="),
            "ca_pem": self.certificate,
            "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat(),
        }

    def write_profile(self, **fields):
        path = self.root / "fixture.json"
        path.write_text(json.dumps(self.profile | fields), encoding="utf-8")
        return path

    def validate(self, path, *options):
        return subprocess.run([sys.executable, "-B", str(VALIDATOR), *options, str(path)],
                              capture_output=True, check=False)

    def write_discovery(self, **fields):
        path = self.root / "discovery.json"
        public = {key: value for key, value in self.profile.items() if key in PUBLIC_FIELDS}
        path.write_text(json.dumps(public | fields), encoding="utf-8")
        return path

    def test_cli_discovery_uses_the_project_wifi_key_in_a_private_artifact(self):
        project = self.root / "project"
        kit = project / "engine/netis-nx31-buildkit"
        kit.mkdir(parents=True)
        app = project / "app"
        app.mkdir()
        shutil.copyfile(KIT.parents[1] / "app/netis_wifi.py", app / "netis_wifi.py")
        (project / "catalog").mkdir()
        (project / "catalog/netis-wifi.psk").write_bytes(FIXTURE_WIFI_PSK + b"\n")
        for name in ("run-cli-build.sh", "stage-overlay.sh", "validate-enrollment-profile.py", "versions.conf"):
            shutil.copyfile(KIT / name, kit / name)

        (kit / "build-source.sh").write_text(r'''set -eu
ROOT=$(dirname "$0")
fail() { exit 1; }
source "$ROOT/stage-overlay.sh"
read_netis_wifi_seed
test "$WIFI_FLAVOR" = -private-wifi
test "$2" = --public-discovery
printf '%s\n' "$NETIS_WIFI_PSK_FILE" > "$ROOT/seed-location"
result="$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/$1"
mkdir -- "$result"
cd -- "$result"
image=netis-nx31-openwrt-25.12.6-podkop-amneziawg-nx-discovery-private-wifi-squashfs-sysupgrade.itb
printf '%s\n' "$netis_wifi_psk" > "$image"
sha256sum "$image" > "$image.sha256"
''', encoding="utf-8")
        output = self.root / "output"
        env = os.environ | {"NX_CONTROLLER_OPENWRT_VERSION": "25.12.6"}
        env.pop("NETIS_WIFI_PSK_FILE", None)
        result = subprocess.run(
            ["bash", str(kit / "run-cli-build.sh"), "discovery-source", str(self.write_discovery()), str(output)],
            env=env, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = FIXTURE_WIFI_PSK
        image, = output.glob("*-private-wifi_*/*-private-wifi-squashfs-sysupgrade.itb")
        self.assertEqual(image.read_bytes(), expected + b"\n")
        self.assertEqual(stat.S_IMODE(image.parent.stat().st_mode), 0o700)
        self.assertNotIn(expected, result.stdout + result.stderr)
        self.assertFalse(Path((kit / "seed-location").read_text().strip()).parent.exists())

    def test_private_copy_is_exclusive_and_owner_only(self):
        path = self.write_profile()
        staged = self.root / "staged.json"
        result = self.validate(path, "--private-copy", str(staged))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
        self.assertEqual(path.read_bytes(), staged.read_bytes())
        self.assertNotEqual(self.validate(path, "--private-copy", str(staged)).returncode, 0)
        alias = self.root / "alias.json"
        alias.symlink_to(path)
        self.assertNotEqual(self.validate(alias).returncode, 0)

    def test_invalid_profiles_do_not_leak_their_fields(self):
        for values in (
            {"version": True}, {"token": "not-a-token"}, {"wan_mac": "01:01:02:03:04:05"},
            {"endpoint": "10.250.0.1:51820"}, {"controller_url": "https://user@192.0.2.1:8445"},
            {"expires_at": "2000-01-01T00:00:00Z"}, {"ca_pem": "not a certificate"},
            {"unknown": "unknown-value"},
        ):
            with self.subTest(field=next(iter(values))):
                result = self.validate(self.write_profile(**values))
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(self.profile["token"].encode(), result.stderr)
                self.assertNotIn(self.profile["wireguard_key"].encode(), result.stderr)
        path = self.write_profile()
        path.write_text(path.read_text().replace('"version": 1', '"version": 1, "version": 1'))
        self.assertNotEqual(self.validate(path).returncode, 0)

    def test_discovery_only_accepts_public_profile_fields(self):
        path = self.write_discovery()
        staged = self.root / "staged.json"
        result = self.validate(path, "--discovery", "--public-copy", str(staged))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o644)
        self.assertEqual(path.read_bytes(), staged.read_bytes())
        self.assertNotEqual(self.validate(path, "--discovery", "--public-copy", str(staged)).returncode, 0)
        self.assertNotEqual(self.validate(self.write_profile(), "--discovery").returncode, 0)
        self.assertNotEqual(self.validate(path, "--discovery", "--private-copy", str(staged)).returncode, 0)
        for invalid in (
            {"token": self.profile["token"]},
            {"wireguard_key": self.profile["wireguard_key"]},
            {"wan_mac": self.profile["wan_mac"]},
            {"controller_url": "https://user@192.0.2.1:8446"},
            {"endpoint": "0.0.0.0:51820"},
            {"ca_pem": self.certificate + "\n-----BEGIN PRIVATE KEY-----\nPRIVATE\n-----END PRIVATE KEY-----\n"},
        ):
            with self.subTest(field=next(iter(invalid))):
                result = self.validate(self.write_discovery(**invalid), "--discovery")
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(self.profile["token"].encode(), result.stderr)
                self.assertNotIn(self.profile["wireguard_key"].encode(), result.stderr)

    def test_only_the_deliverables_leave_private_cli_staging(self):
        launcher = self.root / "kit"
        launcher.mkdir()
        for script in ("run-cli-build.sh", "validate-enrollment-profile.py"):
            shutil.copyfile(KIT / script, launcher / script)
        (launcher / "versions.conf").write_text("OPENWRT_VERSION=25.12.6\n")
        (launcher / "build-source.sh").write_text(
            """#!/bin/bash
set -eu
test "$2" = --private-enrollment
test "$(stat -c '%a' "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/profile.json")" = 600
out="$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/$1"
image=netis-nx31-openwrt-25.12.6-podkop-amneziawg-squashfs-sysupgrade.itb
mkdir -p "$out/Reports" "$out/Recovery"
printf 'fake FIT for publication test' >"$out/$image"
(cd "$out" && sha256sum "$image" > "$image.sha256")
cp "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/profile.json" "$out/Recovery/unused.json"
printf 'Embedded NX enrollment profile: per-device\n' >"$out/Reports/source-build-info.txt"
""",
            encoding="utf-8",
        )
        destination = self.root / "private-results"
        destination.mkdir(mode=0o700)
        output = subprocess.run(
            ["bash", str(launcher / "run-cli-build.sh"), "enrolled-source", str(self.write_profile()), str(destination)],
            capture_output=True, check=False, env=dict(os.environ, NX_CONTROLLER_OPENWRT_VERSION="25.12.6"),
        )
        self.assertEqual(output.returncode, 0, output.stderr)
        (result,) = destination.iterdir()
        self.assertIn("_nx-enrolled-source_", result.name)
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o700)
        firmware = next(result.glob("*.itb"))
        self.assertEqual(stat.S_IMODE(firmware.stat().st_mode), 0o600)
        self.assertEqual(hashlib.sha256(firmware.read_bytes()).hexdigest(),
                         (result / (firmware.name + ".sha256")).read_text().split()[0])
        self.assertEqual({entry.name for entry in result.iterdir()},
                         {firmware.name, firmware.name + ".sha256", "source-build-info.txt", "build.log"})
        self.assertEqual({entry.name for entry in launcher.iterdir()},
                         {"run-cli-build.sh", "validate-enrollment-profile.py", "build-source.sh", "versions.conf"})
        for data in (output.stdout, output.stderr, (result / "build.log").read_bytes()):
            self.assertNotIn(self.profile["token"].encode(), data)

    def test_discovery_cli_uses_one_public_profile_and_labels_output(self):
        launcher = self.root / "kit"
        launcher.mkdir()
        for script in ("run-cli-build.sh", "validate-enrollment-profile.py"):
            shutil.copyfile(KIT / script, launcher / script)
        (launcher / "versions.conf").write_text("OPENWRT_VERSION=25.12.6\n")
        (launcher / "build-source.sh").write_text(
            """#!/bin/bash
set -eu
test "$2" = --public-discovery
test "$NX_CONTROLLER_SOURCE" = 1
test "$(stat -c '%a' "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/discovery.json")" = 644
test ! -e "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/profile.json"
out="$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/$1"
image=netis-nx31-openwrt-25.12.6-podkop-amneziawg-nx-discovery-squashfs-sysupgrade.itb
mkdir -p "$out/Reports"
printf 'fake FIT for publication test' >"$out/$image"
(cd "$out" && sha256sum "$image" > "$image.sha256")
printf 'Embedded NX discovery profile: controller public parameters\n' >"$out/Reports/source-build-info.txt"
""",
            encoding="utf-8",
        )
        destination = self.root / "shared-results"
        output = subprocess.run(
            ["bash", str(launcher / "run-cli-build.sh"), "discovery-source", str(self.write_discovery()), str(destination)],
            capture_output=True, check=False, env=dict(os.environ, NX_CONTROLLER_OPENWRT_VERSION="25.12.6"),
        )
        self.assertEqual(output.returncode, 0, output.stderr)
        (result,) = destination.iterdir()
        self.assertIn("_nx-discovery-source_", result.name)
        (firmware,) = result.glob("*.itb")
        self.assertIn("-nx-discovery-", firmware.name)
        self.assertFalse((result / "discovery.json").exists())

    @unittest.skipUnless(shutil.which("rsync") and shutil.which("flock"), "requires rsync and flock")
    def test_gui_runner_stages_public_discovery_only_for_the_selected_build(self):
        launcher = self.root / "kit"
        launcher.mkdir()
        home = self.root / "home"
        home.mkdir()
        for script in ("run-gui-build.sh", "validate-enrollment-profile.py"):
            shutil.copyfile(KIT / script, launcher / script)
        for script in ("check-config.sh", "check-package-list.py"):
            (launcher / script).touch()
        (launcher / "build-source.sh").write_text(
            """#!/bin/bash
set -eu
test "$NX_CONTROLLER_SOURCE" = 1
case "$#" in
    1)
        if [ -n "${NETIS_WIFI_PSK_FILE:-}" ]; then
            test "$(stat -c '%a' "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT")" = 700
            out="$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/$1"
        else
            test -z "${OPENWRT_BUILDER_CLI_OUTPUT_ROOT:-}"
            out="$PWD/output/$1"
        fi
        marker=standard
        ;;
    2)
        test "$2" = --public-discovery
        test "$(stat -c '%a' "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/discovery.json")" = 644
        test ! -e "$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/profile.json"
        out="$OPENWRT_BUILDER_CLI_OUTPUT_ROOT/$1"
        marker=discovery
        ;;
    *) exit 1 ;;
esac
if [ -n "${NETIS_WIFI_PSK_FILE:-}" ]; then
    test "$(stat -c '%a' "$NETIS_WIFI_PSK_FILE")" = 600
    test "$(stat -c '%a' "$(dirname "$NETIS_WIFI_PSK_FILE")")" = 700
    cmp -s -- "$NETIS_WIFI_PSK_FILE" "$EXPECTED_WIFI_PSK_FILE"
    marker="$marker-wifi"
fi
test "${EXPECTED_BUILD_FAILURE:-}" != 1
mkdir -p "$out"
printf '%s' "$marker" >"$out/image.itb"
""",
            encoding="utf-8",
        )
        profile = self.write_discovery()
        private_dir = self.root / "private"
        private_dir.mkdir(mode=0o700)
        psk_file = private_dir / "wifi-psk"
        psk_file.write_bytes(FIXTURE_WIFI_PSK + b"\n")
        psk_file.chmod(0o600)
        env = dict(os.environ, HOME=str(home), NX_CONTROLLER_SOURCE="1", NX_CONTROLLER_OPENWRT_VERSION="25.12.6",
                   EXPECTED_WIFI_PSK_FILE=str(psk_file))
        env.pop("NETIS_WIFI_PSK_FILE", None)
        for index, (mode, args, settings) in enumerate((
            ("discovery-wifi", [str(profile)], {"NETIS_WIFI_PSK_FILE": str(psk_file)}),
            ("standard-wifi", [], {"NETIS_WIFI_PSK_FILE": str(psk_file)}),
            ("discovery", [str(profile)], {}),
            ("standard", [], {}),
        ), start=1):
            run = f"openwrt-25.12.6_source_{index:032x}"
            result = subprocess.run(
                ["bash", str(launcher / "run-gui-build.sh"), "source", run, *args],
                capture_output=True, check=False, env=env | settings,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"BUILDER_RUN_COMPLETE={run}".encode(), result.stdout)
            pending = launcher / "work" / "pending-results" / run
            self.assertEqual((pending / "image.itb").read_text(), mode)
            self.assertEqual({entry.name for entry in pending.iterdir()}, {"image.itb"})
            for output in (result.stdout, result.stderr, (launcher / "build-source.log").read_bytes()):
                self.assertNotIn(FIXTURE_WIFI_PSK, output)
        failed_run = f"openwrt-25.12.6_source_{100:032x}"
        failed = subprocess.run(
            ["bash", str(launcher / "run-gui-build.sh"), "source", failed_run, str(profile)],
            capture_output=True, check=False,
            env=env | {"NETIS_WIFI_PSK_FILE": str(psk_file), "EXPECTED_BUILD_FAILURE": "1"},
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn(FIXTURE_WIFI_PSK, failed.stdout + failed.stderr)
        self.assertFalse((launcher / "work" / "pending-results" / failed_run).exists())
        self.assertEqual(list(home.rglob(".gui-result.*")), [])
        self.assertEqual(list(home.rglob("wifi-psk")), [])

    @unittest.skipUnless(shutil.which("rsync"), "requires rsync")
    def test_overlay_embeds_wifi_only_from_a_private_explicit_seed(self):
        overlay = self.root / "overlay"
        build = self.root / "build"
        for directory in (
            "etc/uci-defaults", "etc/hotplug.d", "usr/lib/openwrt-builder",
            "etc/nx-enrollment", "etc/nx-discovery", "etc/openwrt-builder",
        ):
            (overlay / directory).mkdir(parents=True)
        lib = overlay / "usr/lib/openwrt-builder"
        for script in ("dnsmasq-reload", "init-wifi"):
            (lib / script).touch()
        (overlay / "etc/nx-enrollment/profile.json").write_bytes(self.write_profile().read_bytes())
        (overlay / "etc/nx-discovery/profile.json").write_bytes(self.write_discovery().read_bytes())
        (overlay / "etc/openwrt-builder/wifi-psk").write_bytes(FIXTURE_WIFI_PSK + b"\n")
        private_dir = self.root / "private"
        private_dir.mkdir(mode=0o700)
        seed = private_dir / "fixed-credential"
        seed.write_bytes(FIXTURE_WIFI_PSK + b"\n")
        seed.chmod(0o600)
        args = ["bash", "-c", """
            set -eu
            fail() { printf '%s\\n' "$*" >&2; exit 1; }
            source "$1"
            read_netis_wifi_seed
            stage_netis_overlay "$2" "$3" --delete --delete-excluded
            verify_netis_wifi_seed "$3"
        """, "bash", str(KIT / "stage-overlay.sh"), str(overlay), str(build)]

        private = dict(os.environ, NETIS_WIFI_PSK_FILE=str(seed))
        built = subprocess.run(args, env=private, capture_output=True, check=False)
        self.assertEqual(built.returncode, 0, built.stderr)
        packaged = build / "etc/openwrt-builder/wifi-psk"
        self.assertEqual(packaged.read_bytes(), seed.read_bytes())
        self.assertEqual(stat.S_IMODE(packaged.stat().st_mode), 0o600)
        self.assertNotIn(FIXTURE_WIFI_PSK, built.stdout + built.stderr)

        shared = dict(private, NETIS_WIFI_PSK_FILE="")
        subprocess.run(args, env=shared, capture_output=True, check=True)
        self.assertFalse((build / "etc/nx-enrollment").exists())
        self.assertFalse((build / "etc/nx-discovery").exists())
        self.assertFalse(packaged.exists())
        self.assertTrue((build / "usr/lib/openwrt-builder/init-wifi").is_file())

        for contents, mode, parent_mode in (
            (FIXTURE_WIFI_PSK, 0o644, 0o700),
            (FIXTURE_WIFI_PSK, 0o600, 0o750),
            (b"\n" + FIXTURE_WIFI_PSK, 0o600, 0o700),
            (b"malformed-test-input", 0o600, 0o700),
        ):
            with self.subTest(length=len(contents), mode=mode, parent_mode=parent_mode):
                seed.write_bytes(contents)
                seed.chmod(mode)
                private_dir.chmod(parent_mode)
                result = subprocess.run(args, env=private, capture_output=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(contents, result.stdout + result.stderr)
                self.assertFalse(packaged.exists())


if __name__ == "__main__":
    unittest.main()
