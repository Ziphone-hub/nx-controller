import hashlib
import io
import os
from pathlib import Path
import shlex
import stat
import subprocess
import tarfile
import tempfile
import unittest


OVERLAY = Path(__file__).resolve().parents[1] / "engine/netis-nx31-buildkit/overlay"
HELPER = OVERLAY / "usr/lib/openwrt-builder/init-wifi"
FACTORY = OVERLAY / "etc/config/wireless"
DEFAULTS = OVERLAY / "etc/uci-defaults"
UUID = "12345678-9abc-4def-b123-456789abcdef"
EXPECTED_PSK = UUID.replace("-", "")
SELECTED_PSK = hashlib.pbkdf2_hmac("sha1", b"fixture-wifi-passphrase", b"Netis", 4096, 32).hex()


UCI = r'''#!/usr/bin/env python3
import os
from pathlib import Path
import shlex
import sys

args = sys.argv[1:]
config = Path(os.environ["FIXTURE_CONFIG"])
while args[0].startswith("-"):
    flag = args.pop(0)
    if flag in {"-c", "-C", "-t"}:
        value = args.pop(0)
        if flag == "-c":
            config = Path(value)
command = args[0]
wireless = config / "wireless"
sections = {}
for line in wireless.read_text().splitlines():
    words = shlex.split(line)
    if words and words[0] == "config":
        current = sections[words[2]] = (words[1], {})
    elif words and words[0] == "option":
        current[1][words[1]] = words[2]

if command == "changes":
    if config == Path(os.environ["FIXTURE_CONFIG"]) and os.environ.get("FIXTURE_PENDING"):
        print("wireless.default_radio0.ssid='in-progress'")
elif command == "show":
    for name, (kind, _) in sections.items():
        print(f"wireless.{name}={kind}")
elif command == "get":
    _, name, *options = args[1].split(".")
    if name not in sections:
        sys.exit(1)
    kind, values = sections[name]
    if options and options[0] not in values:
        sys.exit(1)
    print(values[options[0]] if options else kind)
elif command == "batch":
    if os.environ.get("FIXTURE_BATCH_ERROR"):
        sys.exit(1)
    for line in sys.stdin:
        verb, value = shlex.split(line)
        if verb == "set":
            selector, content = value.split("=", 1)
            _, section, option = selector.split(".")
            sections[section][1][option] = content
        elif verb == "commit":
            with wireless.open("w") as output:
                for name, (kind, values) in sections.items():
                    print(f"config {kind} '{name}'", file=output)
                    for key, content in values.items():
                        print(f"\toption {key} '{content}'", file=output)
    if os.environ.get("FIXTURE_CONCURRENT_CHANGE"):
        original = Path(os.environ["FIXTURE_CONFIG"]) / "wireless"
        with original.open("a") as output:
            output.write("# concurrent edit\n")
else:
    sys.exit(2)
'''


@unittest.skipUnless(os.name == "posix", "requires a POSIX shell and file modes")
class NetisWifiInitTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.config = self.root / "config"
        self.bin = self.root / "bin"
        self.config.mkdir()
        self.bin.mkdir()
        self.wireless = self.config / "wireless"
        self.wireless.write_bytes(FACTORY.read_bytes())
        self.uuid = self.root / "uuid"
        self.uuid.write_text(UUID + "\n")
        self.mock("uci", UCI)
        self.mock("id", "#!/bin/sh\nprintf '0\\n'\n")
        self.mock("stat", """#!/usr/bin/env python3
import os
import stat
import sys

info = os.lstat(sys.argv[-1])
print(sys.argv[2].replace("%u", "0").replace("%a", f"{stat.S_IMODE(info.st_mode):o}")
      .replace("%s", str(info.st_size)))
""")
        self.psk_file = self.root / "wifi-psk"
        self.helper = self.root / "init-wifi"
        script = HELPER.read_text()
        for needle, replacement in {
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin": f"PATH={shlex.quote(str(self.bin))}:/usr/sbin:/usr/bin:/sbin:/bin",
            "config_dir=/etc/config": f"config_dir={shlex.quote(str(self.config))}",
            "random_source=/proc/sys/kernel/random/uuid": f"random_source={shlex.quote(str(self.uuid))}",
            "wifi_psk_file=/etc/openwrt-builder/wifi-psk": f"wifi_psk_file={shlex.quote(str(self.psk_file))}",
        }.items():
            self.assertIn(needle, script)
            script = script.replace(needle, replacement, 1)
        self.helper.write_text(script)
        self.helper.chmod(0o700)

    def mock(self, name, script):
        command = self.bin / name
        command.write_text(script)
        command.chmod(0o700)

    def run_helper(self, *, trace=False, **fixture):
        command = ["/bin/sh", "-x", self.helper] if trace else ["/bin/sh", self.helper]
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=15,
            env=os.environ | {"FIXTURE_CONFIG": str(self.config)} | fixture,
        )
        self.assertNotIn(EXPECTED_PSK, result.stdout + result.stderr)
        self.assertNotIn(SELECTED_PSK, result.stdout + result.stderr)
        self.assertEqual(list(self.config.glob(".nx-wifi.*")), [])
        return result

    def run_defaults(self, name):
        source = (DEFAULTS / name).read_text()
        restore_lib = self.root / "restored-configs.sh"
        library = HELPER.with_name(restore_lib.name).read_text()
        library = library.replace("/sysupgrade.tgz", str(self.root / "sysupgrade.tgz"))
        library = library.replace("/tmp/sysupgrade.tar", str(self.root / "sysupgrade.tar"))
        restore_lib.write_text(library)
        for path, replacement in {
            "/etc/config/": str(self.config) + "/",
            "/etc/openwrt-builder": str(self.root / "openwrt-builder"),
            "/etc/init.d/": str(self.root / "init.d") + "/",
            "/sysupgrade.tgz": str(self.root / "sysupgrade.tgz"),
            "/tmp/sysupgrade.tar": str(self.root / "sysupgrade.tar"),
            "/usr/lib/openwrt-builder/init-wifi": str(self.helper),
            "/usr/lib/openwrt-builder/restored-configs.sh": str(restore_lib),
            "/var/run/netis-nx31-restored-wireless": str(self.root / "restored-wireless"),
            'tar -xzf "$BACKUP_ARCHIVE" -C /': f'tar -xzf "$BACKUP_ARCHIVE" -C {shlex.quote(str(self.root))}',
        }.items():
            source = source.replace(path, replacement)
        result = subprocess.run(["/bin/sh", "-c", source], text=True, capture_output=True, timeout=15,
                                env=os.environ | {"PATH": f"{self.bin}:{os.environ['PATH']}",
                                                  "FIXTURE_CONFIG": str(self.config)})
        self.assertEqual(result.returncode, 0, result.stderr)

    def save_archive(self, name, members):
        mode = "w:gz" if name.endswith(".tgz") else "w"
        with tarfile.open(self.root / name, mode) as archive:
            for member in members:
                body = b"fixture\n"
                item = tarfile.TarInfo(member)
                item.size = len(body)
                archive.addfile(item, io.BytesIO(body))

    def test_initializes_factory_radios_once_with_private_config(self):
        inode = self.wireless.stat().st_ino
        self.assertEqual(self.run_helper(trace=True).returncode, 0)
        updated = self.wireless.read_text()
        self.assertEqual(updated.count("option disabled '0'"), 2)
        self.assertEqual(updated.count("option ssid 'Netis'"), 2)
        self.assertEqual(updated.count(f"option key '{EXPECTED_PSK}'"), 2)
        self.assertEqual(stat.S_IMODE(self.wireless.stat().st_mode), 0o600)
        self.assertNotEqual(self.wireless.stat().st_ino, inode)
        self.uuid.write_text("unavailable\n")
        self.assertEqual(self.run_helper().returncode, 0)
        self.assertEqual(self.wireless.read_text(), updated)

    def test_selected_psk_enables_both_factory_radios_without_random_input(self):
        self.psk_file.write_text(SELECTED_PSK + "\n")
        self.psk_file.chmod(0o600)
        self.uuid.write_text("unavailable\n")

        result = self.run_helper(trace=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        updated = self.wireless.read_text()
        self.assertEqual(updated.count("option disabled '0'"), 2)
        self.assertEqual(updated.count("option ssid 'Netis'"), 2)
        self.assertEqual(updated.count(f"option key '{SELECTED_PSK}'"), 2)
        self.assertEqual(stat.S_IMODE(self.wireless.stat().st_mode), 0o600)

        inode = self.wireless.stat().st_ino
        self.assertEqual(self.run_helper().returncode, 0)
        self.assertEqual(self.wireless.read_text(), updated)
        self.assertEqual(self.wireless.stat().st_ino, inode)

    def test_invalid_selected_psk_leaves_factory_radios_disabled(self):
        before = self.wireless.read_bytes()
        for contents, mode in (
            (b"malformed-fixture-psk\n", 0o600),
            (("\n" + SELECTED_PSK).encode(), 0o600),
            ((SELECTED_PSK + "\nother\n").encode(), 0o600),
            ((SELECTED_PSK + "\n").encode(), 0o644),
        ):
            with self.subTest(length=len(contents), mode=mode):
                self.psk_file.write_bytes(contents)
                self.psk_file.chmod(mode)
                result = self.run_helper()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("malformed-fixture-psk", result.stdout + result.stderr)
                self.assertEqual(self.wireless.read_bytes(), before)

        self.psk_file.unlink()
        target = self.root / "linked-psk"
        target.write_text(SELECTED_PSK + "\n")
        target.chmod(0o600)
        self.psk_file.symlink_to(target)
        self.assertNotEqual(self.run_helper().returncode, 0)
        self.assertEqual(self.wireless.read_bytes(), before)

    def test_leaves_non_factory_profiles_byte_for_byte(self):
        factory = self.wireless.read_text()
        cases = (
            factory.replace("'Netis'", "'Existing Home'", 1),
            factory + "\toption key 'existing-password'\n",
            factory + "config wifi-iface 'guest'\n\toption network 'guest'\n",
            factory.replace("option disabled '1'", "option disabled '0'", 1),
        )
        for config in cases:
            with self.subTest(config=config):
                self.wireless.write_text(config)
                self.assertEqual(self.run_helper().returncode, 0)
                self.assertEqual(self.wireless.read_text(), config)

    def test_firstboot_keeps_restored_wifi_after_archive_marker_is_gone(self):
        self.psk_file.write_text(SELECTED_PSK + "\n")
        self.psk_file.chmod(0o600)
        original = self.wireless.read_text().replace("option ssid 'Netis'", "option ssid 'Existing home'")
        original = original.replace("option encryption 'psk2'", "option encryption 'psk2'\n\toption key 'old-local-psk'")
        self.wireless.write_text(original)
        inode = self.wireless.stat().st_ino
        self.mock("uci", "#!/bin/sh\nexit 0\n")
        self.run_defaults("99-netis-nx31-firstboot")
        self.mock("uci", UCI)
        self.assertEqual(self.run_helper().returncode, 0)
        self.assertEqual(self.wireless.read_text(), original)
        self.assertEqual(self.wireless.stat().st_ino, inode)

    def test_wifi_defaults_leave_archive_restored_settings_alone(self):
        self.save_archive("sysupgrade.tgz", ["./etc/config/wireless"])
        self.mock("init-wifi", "#!/bin/sh\nexit 99\n")
        self.helper = self.bin / "init-wifi"
        original = self.wireless.read_bytes()
        self.run_defaults("99-netis-nx31-wifi")
        self.assertEqual(self.wireless.read_bytes(), original)

    def test_key_only_archive_runs_wifi_defaults_on_both_radios(self):
        self.psk_file.write_text(SELECTED_PSK + "\n")
        self.psk_file.chmod(0o600)
        for marker in ("sysupgrade.tgz", "sysupgrade.tar"):
            with self.subTest(marker=marker):
                self.wireless.write_bytes(FACTORY.read_bytes())
                self.save_archive(marker, ["etc/nx-agent/wireguard.key"])
                self.run_defaults("99-netis-nx31-wifi")
                self.assertEqual(self.wireless.read_text().count(f"option key '{SELECTED_PSK}'"), 2)
                self.assertEqual(self.wireless.read_text().count("option disabled '0'"), 2)
                (self.root / marker).unlink()

    def test_firstboot_applies_only_defaults_for_absent_configs(self):
        cfg = ("network", "dhcp", "system", "firewall", "luci", "wireless")
        calls = self.root / "uci.calls"
        self.mock("uci", f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(calls))}\n')
        for restored in ((), ("key",), ("network", "system"), ("dhcp", "luci", "firewall"), cfg):
            with self.subTest(restored=restored):
                for name in cfg:
                    (self.config / name).write_text("saved " + name)
                calls.write_text("")
                if restored:
                    self.save_archive("sysupgrade.tgz", ["./etc/config/" + n for n in restored if n != "key"])
                    self.save_archive("sysupgrade.tar", ["etc/nx-agent/wireguard.key"])
                self.run_defaults("99-netis-nx31-firstboot")
                for name in ("dhcp", "network"):
                    self.assertEqual((self.config / name).read_text() == "saved " + name, name in restored)
                text = calls.read_text()
                for name, write in (("luci", "luci.main.lang=ru"), ("system", "system.@system[0].timezone=MSK-3"),
                                    ("firewall", "firewall.@defaults[0].flow_offloading=0")):
                    self.assertEqual(write in text, name not in restored)
                for name in ("network", "dhcp"):
                    self.assertEqual(("commit " + name) in text, name not in restored)
                for name in ("sysupgrade.tgz", "sysupgrade.tar"):
                    (self.root / name).unlink(missing_ok=True)

    def test_unreadable_restore_index_preserves_existing_wireless(self):
        (self.root / "sysupgrade.tgz").write_bytes(b"invalid archive")
        self.mock("init-wifi", "#!/bin/sh\nexit 99\n")
        self.helper = self.bin / "init-wifi"
        self.run_defaults("99-netis-nx31-wifi")

    def test_selected_embedded_wireless_survives_removal_of_the_archive(self):
        private_dir = self.root / "openwrt-builder"
        private_dir.mkdir()
        cfg = self.root / "etc/config"
        cfg.mkdir(parents=True)
        backup = private_dir / "backup-OpenWrt.tar.gz"
        with tarfile.open(backup, "w:gz") as archive:
            data = self.wireless.read_bytes()
            entry = tarfile.TarInfo("etc/config/wireless")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        self.mock("uci", "#!/bin/sh\nexit 0\n")
        self.run_defaults("99-netis-nx31-firstboot")
        self.assertFalse(backup.exists())
        self.assertEqual((cfg / "wireless").read_bytes(), self.wireless.read_bytes())
        self.mock("init-wifi", "#!/bin/sh\nexit 99\n")
        self.helper = self.bin / "init-wifi"
        self.run_defaults("99-netis-nx31-wifi")

    def test_refuses_partial_update_and_preserves_concurrent_changes(self):
        before = self.wireless.read_text()
        self.assertEqual(self.run_helper(FIXTURE_BATCH_ERROR="1").returncode, 1)
        self.assertEqual(self.wireless.read_text(), before)
        self.assertEqual(self.run_helper(FIXTURE_PENDING="1").returncode, 0)
        self.assertEqual(self.wireless.read_text(), before)
        self.assertEqual(self.run_helper(FIXTURE_CONCURRENT_CHANGE="1").returncode, 0)
        self.assertEqual(self.wireless.read_text(), before + "# concurrent edit\n")

    def test_keeps_factory_wifi_disabled_without_a_generated_password(self):
        before = self.wireless.read_text()
        self.uuid.write_text("unavailable\n")
        self.assertEqual(self.run_helper().returncode, 1)
        self.assertEqual(self.wireless.read_text(), before)


if __name__ == "__main__":
    unittest.main()
