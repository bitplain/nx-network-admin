from contextlib import nullcontext
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from host import gateway, mihomo


class GatewayTests(unittest.TestCase):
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
