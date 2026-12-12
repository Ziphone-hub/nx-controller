import runpy
import unittest
from pathlib import Path


KIT = Path(__file__).resolve().parents[1] / "engine/bpi-r4-pro-8x-buildkit"
defaults = runpy.run_path(str(KIT / "prepare-device-defaults.py"))
render = defaults["render_wan_mac"]
is_previous = defaults["is_previous_wan_mac_script"]
template = (KIT / "defaults/86-nx-bpi-wan-mac").read_text(encoding="utf-8")


class BPIWanMacTests(unittest.TestCase):
    def test_default_preserves_hardware_mac(self):
        rendered = render(template, "")
        self.assertIn("mac=''\n" + '[ -n "$mac" ] || exit 0', rendered)
        self.assertNotIn("@NX_BPI_WAN_MAC@", rendered)

    def test_local_unicast_override_and_next_build(self):
        rendered = render(template, "02:ab:cd:00:00:01")
        self.assertIn("mac='02:AB:CD:00:00:01'", rendered)
        self.assertTrue(is_previous(template, rendered.encode()))
        self.assertTrue(is_previous(template, render(template, "").encode()))
        self.assertFalse(is_previous(template, (rendered + "# local edit\n").encode()))

    def test_invalid_mac_is_rejected(self):
        for value in ("00:00:00:00:00:00", "01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff",
                      "02:ab:cd:00:00", "02:ab:cd:00:00:01\nexit 0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                render(template, value)
