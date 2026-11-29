from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from host import gateway, mihomo


class GatewayTests(unittest.TestCase):
    def test_dns_config_is_bound_to_wireguard_ipv4_and_selective(self):
        state = mihomo._empty_subscriptions()
        dns = {"mode": "fake-ip", "address": "10.77.4.1", "interface": "wg-nx-lab", "lan": None}
        with patch.object(mihomo, "_supports_fakeip_ha", return_value=False):
            files = mihomo._subscription_files(state, gateway_enabled=True, gateway_dns=dns)
        config = json.loads(files[mihomo._subscription_active_config()])
        dns_config = config["dns"]
        self.assertEqual(dns_config["listen"], "10.77.4.1:17853")
        self.assertFalse(dns_config["ipv6"])
        self.assertEqual(dns_config["fake-ip-range"], "198.18.0.1/16")
        self.assertEqual(dns_config["fake-ip-filter-mode"], "rule")
        self.assertEqual(dns_config["fake-ip-filter"], ["RULE-SET,nx-network-admin,fake-ip", "MATCH,real-ip"])
        self.assertEqual(dns_config["nameserver"], ["https://1.1.1.1/dns-query"])
        unit = files[mihomo._subscription_dropin()].decode()
        self.assertIn("After=wg-quick@wg-nx-lab.service", unit)
        self.assertNotIn("RuntimeDirectoryPreserve", unit)
        public = json.loads(mihomo._subscription_config(state, mihomo.SUBSCRIPTION_CREDENTIALS, gateway_enabled=True))
        self.assertNotIn("dns", public)

    def test_optional_lan_rules_limit_dns_by_address_and_tproxy_by_fake_pool(self):
        dns = {
            "mode": "fake-ip", "address": "10.77.4.1",
            "lan": {"interface": "lan0", "address": "192.168.9.1", "network": "192.168.9.0/24"},
        }
        gateway._validate_dns(dns, "wg-nx-lab", ["10.77.4.0/24"])
        rule = gateway._nft_script("wg-nx-lab", ["10.77.4.0/24"], "a" * 32, dns)
        self.assertIn('iifname "lan0" ip saddr 192.168.9.0/24 ip daddr 198.18.0.0/16 jump wireguard', rule)
        self.assertIn('iifname "lan0" ip saddr 192.168.9.0/24 ip daddr 198.18.0.0/16 counter drop', rule)
        self.assertIn('iifname "lan0" ip saddr 192.168.9.0/24 ip daddr 192.168.9.0/24 fib daddr type local '
                      'meta l4proto { tcp, udp } th dport 53 counter dnat ip to 10.77.4.1:17853', rule)
        self.assertIn('iifname "wg-nx-lab" ip saddr { 10.77.4.0/24 } ip daddr 10.77.4.1 '
                      'meta l4proto { tcp, udp } th dport 53 counter dnat ip to 10.77.4.1:17853', rule)
        self.assertRegex(rule, r'ip daddr 10\.77\.4\.1 meta l4proto \{ tcp, udp \} th dport 17853 jump dns_access')
        self.assertRegex(rule, r'iifname "lan0" ip saddr 192\.168\.9\.0/24 ct status dnat counter return\n +counter drop')
        no_lan = gateway._nft_script("wg-nx-lab", ["10.77.4.0/24"], "a" * 32, {**dns, "lan": None})
        self.assertIn("10.77.4.1:17853", no_lan)
        self.assertNotIn("lan0", no_lan)
        self.assertTrue(gateway._dns_port_conflict("192.168.9.2:53", dns))
        self.assertTrue(gateway._dns_port_conflict("[::]:53", dns))
        self.assertFalse(gateway._dns_port_conflict("127.0.0.53:53", dns))
        self.assertFalse(gateway._dns_port_conflict("192.168.9.2:53", {**dns, "lan": None}))

    def test_lan_dns_cannot_use_public_or_overlapping_network(self):
        dns = {"mode": "fake-ip", "address": "10.77.4.1",
               "lan": {"interface": "lan0", "address": "203.0.113.1", "network": "203.0.113.0/24"}}
        with self.assertRaisesRegex(ValueError, "independent private IPv4 subnet"):
            gateway._validate_dns(dns, "wg-nx-lab", ["10.77.4.0/24"])
        dns["lan"]["address"] = "10.77.4.5"
        dns["lan"]["network"] = "10.77.4.0/24"
        with self.assertRaisesRegex(ValueError, "independent private IPv4 subnet"):
            gateway._validate_dns(dns, "wg-nx-lab", ["10.77.4.0/24"])
        with patch.object(gateway, "_run", return_value=SimpleNamespace(stdout='[{"dst":"198.18.50.0/24"}]')):
            with self.assertRaisesRegex(ValueError, "existing IPv4 route"):
                gateway._fake_ip_available()

    def test_gateway_requires_explicit_fake_ip_mode_for_lan_dns(self):
        profile = {"addresses": ["10.77.4.1/24"]}
        args = {"interface": "wg-nx-lab", "lan_address": "192.168.9.1"}
        with self.assertRaisesRegex(ValueError, "LAN DNS requires Fake-IP"):
            gateway._planned_dns(args, "wg-nx-lab", ["10.77.4.0/24"], profile)
        with patch.object(gateway, "_fake_ip_available"):
            dns = gateway._planned_dns({"interface": "wg-nx-lab", "dns_mode": "fake-ip"},
                                       "wg-nx-lab", ["10.77.4.0/24"], profile)
        self.assertEqual(dns, {"mode": "fake-ip", "address": "10.77.4.1", "lan": None})

    def test_lan_scope_reads_link_type_from_full_address_inventory(self):
        links = [
            {"ifname": "wg-nx-lab", "link_type": "none", "flags": ["UP"],
             "addr_info": [{"family": "inet", "local": "10.77.4.1", "prefixlen": 24}]},
            {"ifname": "eth1", "link_type": "ether", "flags": ["UP", "LOWER_UP"],
             "addr_info": [{"family": "inet", "local": "192.168.9.1", "prefixlen": 24}]},
        ]
        with patch.object(gateway, "_run", return_value=SimpleNamespace(stdout=json.dumps(links))) as run:
            self.assertEqual(gateway._lan_scope("192.168.9.1"),
                             {"interface": "eth1", "address": "192.168.9.1", "network": "192.168.9.0/24"})
            run.assert_called_once_with("ip", "-j", "address", "show")

    def test_empty_subscription_gateway_validation_preserves_safe_provider_path(self):
        state = mihomo._empty_subscriptions()
        dns = {"mode": "fake-ip", "address": "10.77.4.1", "interface": "wg-nx-lab", "lan": None}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(mihomo, "STATE_DIR", Path(directory).resolve()), \
                    patch.object(mihomo, "_supports_fakeip_ha", return_value=False), \
                    patch.object(mihomo, "_open", return_value=nullcontext()), \
                    patch.object(mihomo, "_command", return_value=SimpleNamespace(returncode=0)) as run:
                mihomo._validate_subscription_candidate(state, gateway_enabled=True, gateway_dns=dns)
                args, kwargs = run.call_args
                self.assertEqual(args[0][1], "-t")
                self.assertEqual(kwargs["env"]["SAFE_PATHS"], str(mihomo.MANAGED_CONFIG.parent))

    def test_fakeip_broker_uses_full_pool_only_when_enabled(self):
        dns = {"mode": "fake-ip", "address": "10.77.4.1", "interface": "wg-nx-lab", "lan": None}
        with patch.object(mihomo, "_supports_fakeip_ha", return_value=True):
            for active, pool in ((False, "198.18.0.1/18"), (True, "198.18.0.1/16")):
                with self.subTest(active=active), patch.object(mihomo, "_fakeip_marker_active", return_value=active):
                    config = {}
                    mihomo._managed_gateway_dns(config, dns)
                    self.assertEqual(config["dns"]["fake-ip-range"], pool)

    def test_packet_capture_is_scoped_and_fails_closed(self):
        rule = gateway._nft_script("wg-nx-lab", ["10.77.4.0/24"], "a" * 32)
        self.assertIn('iifname "wg-nx-lab" jump wireguard', rule)
        self.assertIn("policy accept", rule)
        self.assertIn("ip daddr { 10.77.4.0/24 } return", rule)
        self.assertIn("meta nfproto ipv6 counter drop", rule)
        self.assertRegex(rule, r"meta l4proto \{ tcp, udp \} tproxy ip to 127\.0\.0\.1:17893 .* accept\n +counter drop")
        self.assertIn('iifname "wg-nx-lab" ip daddr != { 10.77.4.0/24 } counter drop', rule)
        self.assertNotIn("flush ruleset", rule)

    def test_routing_preflight_refuses_overlapping_fwmark(self):
        other_rule = {"priority": 98, "src": "all", "fwmark": "0x4e580000",
                      "fwmask": "0xffff0000", "table": "99"}
        commands = [SimpleNamespace(returncode=0, stdout="[]", stderr=""),
                    SimpleNamespace(stdout=json.dumps([other_rule]))]
        with patch.object(gateway, "_run", side_effect=commands):
            with self.assertRaisesRegex(ValueError, "selector is in use"):
                gateway._routing()

    def test_missing_route_table_may_leave_partial_iproute_json(self):
        commands = [SimpleNamespace(returncode=2, stdout="[", stderr="FIB table does not exist"),
                    SimpleNamespace(stdout="[]")]
        with patch.object(gateway, "_run", side_effect=commands):
            self.assertEqual(gateway._routing(), (False, False))

    def test_unknown_transaction_rollback_does_not_modify_system(self):
        policy = {"writes_enabled": True, "wg": {"allow_gateway": True}, "mihomo": {"allow_install": True}}
        with patch.object(mihomo, "_locked", return_value=nullcontext()), patch.object(gateway, "_load_state", return_value=None):
            with patch.object(gateway, "_run") as run:
                self.assertEqual(gateway.handle("gateway.rollback", {"token": "a" * 32}, policy),
                                 {"rolled_back": True})
                run.assert_not_called()

    def test_preview_requires_explicit_gateway_authorization(self):
        policy = {"writes_enabled": True, "write_scopes": ["wireguard"],
                  "wg": {"allow_gateway": True}, "mihomo": {"allow_install": True}}
        with patch.object(gateway, "_run") as run:
            with self.assertRaisesRegex(ValueError, "policy does not allow"):
                gateway.handle("gateway.preview", {"interface": "wg-nx1"}, policy)
            run.assert_not_called()

    def test_gateway_uses_mihomo_runtime_overlay_without_altering_install_defaults(self):
        state = mihomo._empty_subscriptions()
        base = json.loads(mihomo._install_content()[mihomo.MANAGED_CONFIG][0])
        self.assertNotIn("tproxy-port", base)
        self.assertEqual(mihomo._subscription_files(state, gateway_enabled=False),
                         {mihomo._subscription_active_config(): None, mihomo._subscription_dropin(): None})
        files = mihomo._subscription_files(state, gateway_enabled=True)
        runtime = json.loads(files[mihomo._subscription_active_config()])
        unit = files[mihomo._subscription_dropin()].decode()
        self.assertEqual(runtime["tproxy-port"], mihomo.GATEWAY_PORT)
        self.assertEqual(runtime["bind-address"], "127.0.0.1")
        self.assertFalse(runtime["allow-lan"])
        self.assertEqual(runtime["rules"], base["rules"])
        self.assertIn("AmbientCapabilities=CAP_NET_RAW", unit)
        self.assertIn("CapabilityBoundingSet=CAP_NET_RAW", unit)

    def test_gateway_keeps_subscription_selector_and_direct_fallback(self):
        state = {"route": "vpn", "subscriptions": {
            "edge": {"url": "https://example.com/example", "digest": "a" * 64},
        }}
        files = mihomo._subscription_files(state, gateway_enabled=True)
        runtime = json.loads(files[mihomo._subscription_active_config()])
        self.assertEqual(runtime["rules"], ["RULE-SET,nx-network-admin,NX-VPN", "MATCH,DIRECT"])
        self.assertEqual(runtime["proxy-groups"][0]["use"], ["nx-sub-edge"])
        self.assertEqual(runtime["tproxy-port"], mihomo.GATEWAY_PORT)


if __name__ == "__main__":
    unittest.main()
