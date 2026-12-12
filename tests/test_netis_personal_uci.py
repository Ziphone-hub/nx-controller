import runpy
import unittest
from pathlib import Path


MODULE = Path(__file__).resolve().parents[1] / "engine/netis-nx31-buildkit/netis-personal-uci.py"
UCI = runpy.run_path(str(MODULE))
filter_amneziawg = UCI["filter_amneziawg"]
uci_options = UCI["uci_options"]


class NetisPersonalUciTests(unittest.TestCase):
    def test_removes_awg_interface_peer_and_dependents_but_retains_lan_and_wireguard(self):
        network = b"""# Network configuration
config interface 'lan'
    option ipaddr '192.168.11.1'
config interface 'awg0'
    option proto 'amneziawg'
    option private_key 'synthetic-only'
config amneziawg_awg0
    option persistent_keepalive '25'
config route 'awg_route'
    option interface 'awg0'
config rule 'awg_rule'
    option in '@awg0'
# Native WireGuard stays.
config interface 'other_vpn'
    option proto 'wireguard'
config wireguard_other_vpn
    option persistent_keepalive '10'
"""
        firewall = b"""config zone 'uplink'
    option name 'wan'
    list network 'wan'
    list network 'awg0'
config zone 'vpn_only'
    option name 'vpn'
    list network 'awg0'
config forwarding 'lan_wan'
    option src 'lan'
    option dest 'wan'
config forwarding 'lan_vpn'
    option src 'lan'
    option dest 'vpn'
config include 'podkop_rule'
    option path '/usr/share/podkop/filter.nft'
config include 'custom_rule'
    option path '/etc/firewall.user'
"""
        dhcp = b"""config dhcp 'awg0'
    option interface 'awg0'
config dhcp 'lan'
    option interface 'lan'
"""
        filtered = filter_amneziawg(network, firewall, dhcp)
        self.assertEqual(filtered["etc/config/network"], b"""# Network configuration
config interface 'lan'
    option ipaddr '192.168.11.1'
# Native WireGuard stays.
config interface 'other_vpn'
    option proto 'wireguard'
config wireguard_other_vpn
    option persistent_keepalive '10'
""")
        self.assertEqual(filtered["etc/config/firewall"], b"""config zone 'uplink'
    option name 'wan'
    list network 'wan'
config forwarding 'lan_wan'
    option src 'lan'
    option dest 'wan'
config include 'custom_rule'
    option path '/etc/firewall.user'
""")
        self.assertEqual(filtered["etc/config/dhcp"], b"config dhcp 'lan'\n    option interface 'lan'\n")

    def test_restores_podkop_dnsmasq_shadows_and_keeps_independent_dns(self):
        dhcp = b"""config dnsmasq
    list server '127.0.0.42'
    list server '192.0.2.1'
    list podkop_server '192.0.2.1'
    list podkop_server '/test.example/192.0.2.2'
    option noresolv '1'
    option podkop_noresolv '0'
    option cachesize '0'
    option podkop_cachesize '1000'
    option resolvfile '/tmp/custom-resolv.conf'

# Another resolver remains byte-for-byte identical.
config dnsmasq 'lan2'
    list server '192.0.2.10#53'
    option noresolv '1'
"""
        filtered = filter_amneziawg(b"", None, dhcp)["etc/config/dhcp"]
        self.assertEqual(filtered.count(b"'192.0.2.1'"), 1)
        self.assertIn(b"list server '/test.example/192.0.2.2'", filtered)
        self.assertNotIn(b"podkop_", filtered)
        self.assertNotIn(b"127.0.0.42", filtered)
        self.assertEqual(uci_options(filtered, "dnsmasq"), {
            "noresolv": "0", "cachesize": "1000", "resolvfile": "/tmp/custom-resolv.conf",
        })
        self.assertTrue(filtered.endswith(dhcp[dhcp.index(b"# Another resolver"):]))

    def test_recovers_default_dns_if_proxy_has_no_saved_upstream(self):
        dhcp = b"config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'"
        filtered = filter_amneziawg(b"", None, dhcp)["etc/config/dhcp"]
        self.assertEqual(uci_options(filtered, "dnsmasq"), {"noresolv": "0", "cachesize": "150"})

    def test_preserves_unrelated_named_tls_config_parsing(self):
        uhttpd = b"""config uhttpd 'fallback'
    option cert '/etc/uhttpd.crt'
config uhttpd 'main' # HTTP daemon
    option cert '/etc/nx-luci-tls/luci.pem'
    option key '/etc/nx-luci-tls/luci.key'
    list listen_https '0.0.0.0:443'
"""
        self.assertEqual(uci_options(uhttpd, "uhttpd", "main"), {
            "cert": "/etc/nx-luci-tls/luci.pem", "key": "/etc/nx-luci-tls/luci.key",
        })


if __name__ == "__main__":
    unittest.main()
