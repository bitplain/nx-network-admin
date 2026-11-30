import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from host import mihomo as m, peer_routes as routes


KEY = base64.b64encode(b"a" * 32).decode()
OTHER = base64.b64encode(b"b" * 32).decode()
IPV4 = "10.8.0.14/32"
IPV6 = "fd42::14/128"
RAW = b"""mode: rule
proxies:
- {name: A, type: tuic}
- {name: B, type: hysteria2}
proxy-groups:
- {name: PROXY, type: fallback, proxies: [A, B]}
rules:
- DOMAIN,keep.direct,DIRECT # first
- RULE-SET,shared,PROXY,no-resolve # same list on both paths
- MATCH,DIRECT
"""


class PeerExitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.config = self.root / "config.yaml"
        self.config.write_bytes(RAW)
        self.policy = {"config": str(self.config), "controller": {"address": "127.0.0.1:9090"}}
        self.wg_policy = {"interfaces": ["wg0"]}
        self.live_yaml = RAW
        self.fail_update = False
        self.peers = {("wg0", KEY): ([IPV4, IPV6], True), ("wg0", OTHER): (["10.8.0.15/32"], True)}
        for replacement in (
            patch.object(m, "STATE_DIR", self.root / "state"),
            patch.object(m, "_adopted_live_config"),
            patch.object(m, "_validate_config"),
            patch.object(m, "_controller_request", side_effect=self.controller),
            patch.object(routes, "_configured_addresses", return_value=self.peers),
        ):
            replacement.start()
            self.addCleanup(replacement.stop)

    def controller(self, _, method, path, body=None):
        if (method, path) == ("GET", "/configs"):
            return {"mode": "rule"}
        if (method, path) == ("GET", "/proxies"):
            return {"proxies": {"A": {"type": "Tuic"}, "B": {"type": "Hysteria2"},
                                "REJECT": {"type": "Reject"}, "PROXY": {"type": "Fallback", "all": ["A", "B"]}}}
        if (method, path) == ("PUT", "/configs?force=false"):
            if self.fail_update:
                self.fail_update = False
                raise ValueError("fixture reload failure")
            self.live_yaml = self.config.read_bytes()
            return
        if (method, path) == ("GET", "/rules"):
            return {"rules": [{"proxy": routes._split(rule)[-2 if rule.endswith(",no-resolve") else -1]}
                              for rule in m._yaml_object(self.live_yaml)["rules"]]}
        self.fail(f"Unexpected controller request {method} {path}")

    def request(self, operation, args):
        return m.handle("mihomo." + operation, args, self.policy, wg_policy=self.wg_policy, peer_routes_write=True)

    def route(self, exit_name):
        args = {"interface": "wg0", "public_key": KEY, "exit": exit_name}
        plan = self.request("peer_exit.preview", args)
        return self.request("peer_exit.apply", {**args, "revision": plan["revision"]})

    def test_apply_and_clear_restore_exact_rules_and_keep_both_address_families(self):
        applied = self.route("B")
        lines = self.config.read_text()
        self.assertIn("SRC-IP-CIDR,10.8.0.14/32", lines)
        self.assertIn("SRC-IP-CIDR,fd42::14/128", lines)
        self.assertIn("(RULE-SET,shared,no-resolve)),REJECT", lines)
        self.assertIn("RULE-SET,shared,PROXY,no-resolve # same list", lines)
        self.assertNotIn("10.8.0.15", lines)
        self.assertEqual(routes.inventory(m._Host(self.policy), self.wg_policy)["peers"][0]["mode"], "managed")
        with self.assertRaisesRegex(ValueError, "before revoking"):
            routes.guard_wireguard("wg.revoke.preview", {"interface": "wg0", "public_key": KEY})
        self.request("rollback", {"token": applied["token"]})
        self.assertEqual(self.config.read_bytes(), RAW)
        self.assertEqual(routes.read_state(), [])
        self.route("B")
        self.route("")
        self.assertEqual(self.config.read_bytes(), RAW)

    def test_failed_reload_restores_original_config_and_peer_assignments(self):
        self.fail_update = True
        with self.assertRaisesRegex(ValueError, "previous settings restored"):
            self.route("B")
        self.assertEqual(self.config.read_bytes(), RAW)
        self.assertEqual(self.live_yaml, RAW)
        self.assertEqual(routes.read_state(), [])

    def test_legacy_rule_is_detected_but_not_replaced(self):
        legacy = b"- AND,((SRC-IP-CIDR,10.8.0.14/32),(RULE-SET,shared)),A\n"
        self.live_yaml = RAW.replace(b"- RULE-SET,shared", legacy + b"- RULE-SET,shared")
        self.config.write_bytes(self.live_yaml)
        view = routes.inventory(m._Host(self.policy), self.wg_policy)
        self.assertEqual((view["peers"][0]["mode"], view["peers"][0]["exit"]), ("legacy", "A"))
        with self.assertRaisesRegex(ValueError, "existing manual rule"):
            self.route("B")
        self.assertIn(legacy, self.config.read_bytes())

    def test_exact_source_rule_is_read_only_and_conflicts_stay_visible(self):
        existing = (
            b"- SRC-IP-CIDR,10.8.0.14/32,A\n"
            b"- SRC-IP-CIDR6,fd42:0::14/128,A\n"
            b"- SRC-IP-CIDR,10.8.0.15/32,B\n"
        )
        cases = (
            (b"", ("legacy", "A"), ("legacy", "B")),
            (b"- SRC-IP-CIDR,10.8.0.14/32,B\n", ("conflict", ""), ("legacy", "B")),
            (b"- SRC-IP-CIDR,10.8.0.0/24,B\n", ("conflict", ""), ("conflict", "")),
        )
        for added, expected_first, expected_second in cases:
            with self.subTest(added=added):
                self.live_yaml = RAW.replace(b"- RULE-SET,shared", added + existing + b"- RULE-SET,shared")
                self.config.write_bytes(self.live_yaml)
                first, second = routes.inventory(m._Host(self.policy), self.wg_policy)["peers"]
                self.assertEqual((first["mode"], first["exit"]), expected_first)
                self.assertEqual((second["mode"], second["exit"]), expected_second)
                self.assertFalse(first["editable"])
                self.assertFalse(second["editable"])
                with self.assertRaisesRegex(ValueError, "existing manual rule"):
                    self.route("B")

    def test_new_shared_provider_inherits_existing_assignment(self):
        self.route("B")
        original = self.config.read_bytes()
        candidate = original.replace(b"- MATCH,DIRECT", b"- RULE-SET,new-list,PROXY\n- MATCH,DIRECT")
        result = routes.refresh_rules(original, candidate)
        self.assertIn(b"(RULE-SET,new-list)),B", result)
        self.assertIn(b"(RULE-SET,new-list)),REJECT", result)
        self.assertIn(b"- RULE-SET,new-list,PROXY", result)
