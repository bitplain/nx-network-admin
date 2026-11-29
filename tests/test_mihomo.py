import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from host import mihomo


class MihomoTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.config = self.root / "config.yaml"
        self.provider = self.root / "grok.yaml"
        self.provider.write_text("payload:\n  - DOMAIN,grok.com\n")
        self.config.write_text(json.dumps({
            "rule-providers": {
                "grok": {
                    "type": "file", "path": str(self.provider),
                    "behavior": "classical", "format": "yaml",
                }
            },
            "rules": ["RULE-SET,grok,PROXY", "MATCH,DIRECT"],
        }))
        self.policy = {
            "config": str(self.config), "binary": str(self.root / "mihomo"),
            "providers": {"grok": {"path": str(self.provider), "group": "PROXY"}},
            "controller": {"address": "127.0.0.1:9090"},
        }
        self.state = patch.object(mihomo, "STATE_DIR", self.root / "state")
        self.state.start()
        self.addCleanup(self.state.stop)
        self.validation = patch.object(mihomo, "_validate_config")
        self.validation.start()
        self.addCleanup(self.validation.stop)
        self.api = patch.object(mihomo, "_controller_request", side_effect=self.controller)
        self.api.start()
        self.addCleanup(self.api.stop)
        self.runtime = ["DOMAIN,grok.com"]
        self.fail_refreshes = 0

    def controller(self, controller, method, path):
        if (method, path) == ("GET", "/providers/rules"):
            return {"providers": {"grok": {
                "name": "grok", "vehicleType": "File", "behavior": "Classical",
                "ruleCount": len(self.runtime),
            }}}
        if (method, path) == ("GET", "/rules"):
            return {"rules": [{"type": "RuleSet", "payload": "grok", "proxy": "PROXY"}]}
        if (method, path) == ("PUT", "/providers/rules/grok"):
            if self.fail_refreshes:
                self.fail_refreshes -= 1
                raise ValueError("Mihomo controller request failed")
            self.runtime = yaml.safe_load(self.provider.read_text())["payload"] or []
            return None
        self.fail(f"Unexpected controller request {method} {path}")

    def preview(self, rules):
        return mihomo.handle("mihomo.rules.preview", {"provider": "grok", "rules": rules}, self.policy)

    def apply(self, rules, revision):
        return mihomo.handle("mihomo.rules.apply", {
            "provider": "grok", "rules": rules, "revision": revision,
        }, self.policy)

    def test_preview_canonicalizes_without_mutation_and_apply_is_reversible(self):
        rules = [" domain , GrOk.com. ", "DOMAIN-SUFFIX,Example.NET", "DOMAIN,grok.com"]
        preview = self.preview(rules)
        self.assertEqual(self.provider.read_text(), "payload:\n  - DOMAIN,grok.com\n")
        result = self.apply(rules, preview["revision"])
        self.assertEqual(self.runtime, ["DOMAIN,grok.com", "DOMAIN-SUFFIX,example.net"])
        inventory = mihomo.handle("mihomo.inventory", {}, self.policy)
        self.assertEqual(inventory["providers"][0]["rules"], self.runtime)
        mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
        self.assertEqual(self.provider.read_text(), "payload:\n  - DOMAIN,grok.com\n")
        self.assertEqual(self.runtime, ["DOMAIN,grok.com"])

    def test_last_rule_can_be_deleted_and_restored(self):
        preview = self.preview([])
        result = self.apply([], preview["revision"])
        self.assertEqual(self.runtime, [])
        self.assertEqual(mihomo.handle("mihomo.inventory", {}, self.policy)["providers"][0]["rules"], [])
        mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
        self.assertEqual(self.runtime, ["DOMAIN,grok.com"])

    def test_stale_preview_cannot_overwrite_external_change(self):
        rules = ["DOMAIN,example.net"]
        preview = self.preview(rules)
        replacement = "payload:\n  - DOMAIN,grok.com\n# external maintenance\n"
        self.provider.write_text(replacement)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.apply(rules, preview["revision"])
        self.assertEqual(self.provider.read_text(), replacement)

    def test_failed_refresh_restores_original_and_reloads_it(self):
        rules = ["DOMAIN,example.net"]
        preview = self.preview(rules)
        self.fail_refreshes = 1
        with self.assertRaisesRegex(ValueError, "restored"):
            self.apply(rules, preview["revision"])
        self.assertEqual(self.provider.read_text(), "payload:\n  - DOMAIN,grok.com\n")
        self.assertEqual(self.runtime, ["DOMAIN,grok.com"])

    def test_unknown_runtime_state_is_recovered_before_later_apply(self):
        rules = ["DOMAIN,example.net"]
        preview = self.preview(rules)
        self.fail_refreshes = 2
        with self.assertRaisesRegex(RuntimeError, "needs recovery"):
            self.apply(rules, preview["revision"])
        self.assertEqual(self.provider.read_text(), "payload:\n  - DOMAIN,grok.com\n")
        self.assertTrue((self.root / "state" / "pending").is_file())
        self.assertTrue(self.apply(rules, preview["revision"])["token"])
        self.assertEqual(self.runtime, rules)
        self.assertFalse((self.root / "state" / "pending").exists())

    def test_stale_preview_cannot_target_a_changed_controller(self):
        rules = ["DOMAIN,example.net"]
        preview = self.preview(rules)
        self.policy["controller"]["address"] = "127.0.0.1:9191"
        with self.assertRaisesRegex(ValueError, "stale"):
            self.apply(rules, preview["revision"])
        self.assertEqual(self.runtime, ["DOMAIN,grok.com"])

    def test_rejects_rules_with_embedded_policy_or_transport(self):
        for value in (
            "DOMAIN,example.net,DIRECT", "DOMAIN,http://example.net",
            "DOMAIN,example.net\n- MATCH", "RULE-SET,another-provider",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.preview([value])

    def test_rejects_probe_for_unapproved_domain_before_network_call(self):
        with self.assertRaisesRegex(ValueError, "allowlist"):
            mihomo.handle("mihomo.probe", {"provider": "grok", "domain": "example.net"}, self.policy)

    def test_rejects_non_loopback_controller(self):
        self.policy["controller"] = {"address": "192.0.2.1:9090"}
        with self.assertRaisesRegex(ValueError, "loopback"):
            self.preview(["DOMAIN,example.net"])

    def test_domain_appends_without_normalizing_or_deduplicating_existing_rules(self):
        previous = ["DOMAIN,grok.com", "DOMAIN-REGEX,^example[.]net$", "DOMAIN,grok.com"]
        original = mihomo._provider_bytes(previous)
        self.provider.write_bytes(original)
        self.runtime = list(previous)
        args = {"provider": "grok", "domain": "Example.COM.", "domain_type": "DOMAIN-SUFFIX"}
        plan = mihomo.handle("mihomo.domain.preview", args, self.policy)
        self.assertEqual(plan["summary"]["added"], ["DOMAIN-SUFFIX,example.com"])
        self.assertEqual(plan["summary"]["removed"], [])
        self.assertEqual(self.provider.read_bytes(), original)
        receipt = mihomo.handle("mihomo.domain.apply", {**args, "revision": plan["revision"]}, self.policy)
        self.assertEqual(self.runtime, [*previous, "DOMAIN-SUFFIX,example.com"])
        with self.assertRaisesRegex(ValueError, "stale"):
            mihomo.handle("mihomo.domain.apply", {**args, "revision": plan["revision"]}, self.policy)
        mihomo.handle("mihomo.rollback", {"token": receipt["token"]}, self.policy)
        self.assertEqual(self.provider.read_bytes(), original)

    def test_domain_append_recognizes_existing_canonical_equivalent(self):
        self.provider.write_bytes(mihomo._provider_bytes(["domain,GroK.COM."]))
        self.runtime = ["domain,GroK.COM."]
        args = {"provider": "grok", "domain": "grok.com", "domain_type": "DOMAIN"}
        plan = mihomo.handle("mihomo.domain.preview", args, self.policy)
        self.assertEqual(plan["summary"]["added"], [])
        self.assertEqual(plan["summary"]["rules"], self.runtime)
        self.assertFalse(mihomo.handle("mihomo.domain.apply", {
            **args, "revision": plan["revision"],
        }, self.policy)["changed"])


class CreatedMihomoRuleProviderTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.config = self.home / "config.yaml"
        self.binary = self.home / "mihomo"
        self.binary.touch()
        self.original = b"""# Existing gateway with operator comments
mode: rule
tun:
  enable: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - DOMAIN,special.test,real-ip
    - MATCH,real-ip
proxy-groups:
  - name: PROXY # preserve the exit order
    type: fallback
    proxies: [wan1, wan2]
  - {name: NX-VPN, type: select, proxies: [PROXY]}
rules:
  - DOMAIN,special.test,PROXY
  - MATCH,DIRECT
"""
        self.config.write_bytes(self.original)
        self.state = self.home / "state"
        self.live = yaml.safe_load(self.original)
        self.runtime = {}
        self.fail_reloads = 0
        self.reload_count = 0
        self.selected = "PROXY"
        self.policy = {"config": str(self.config), "binary": str(self.binary),
                       "controller": {"address": "127.0.0.1:9090"}, "allow_rule_provider_create": True}
        self.proposal = {"provider": "via-nx", "group": "NX-VPN",
                         "domain": "one.example", "domain_type": "DOMAIN", "fake_ip": True}
        self.path = self.home / "nx-network-admin-rules" / "via-nx.yaml"
        for replacement in (patch.object(mihomo, "STATE_DIR", self.state),
                            patch.object(mihomo, "_adopted_live_config"),
                            patch.object(mihomo, "_validate_config"),
                            patch.object(mihomo, "_version", return_value="v1.19.34"),
                            patch.object(mihomo, "_controller_request", side_effect=self.controller)):
            replacement.start()
            self.addCleanup(replacement.stop)

    def controller(self, _controller, method, path, body=None):
        if (method, path) == ("GET", "/proxies"):
            return {"proxies": {"DIRECT": {"type": "Direct"},
                                "PROXY": {"type": "Fallback", "all": ["wan1", "wan2"]},
                                "NX-VPN": {"type": "Selector", "now": self.selected}}}
        if (method, path) == ("GET", "/providers/rules"):
            return {"providers": {name: {"vehicleType": "File", "behavior": "Classical", "ruleCount": len(rules)}
                                  for name, rules in self.runtime.items()}}
        if (method, path) == ("GET", "/rules"):
            rows = [rule.split(",") for rule in self.live["rules"] if rule.startswith("RULE-SET,")]
            return {"rules": [{"type": "RuleSet", "payload": name, "proxy": group} for _, name, group in rows]}
        if (method, path) == ("PUT", "/configs?force=false"):
            self.reload_count += 1
            self.live = yaml.safe_load(self.config.read_bytes())
            self.runtime = {name: yaml.safe_load((self.home / entry["path"]).read_bytes())["payload"]
                            for name, entry in self.live.get("rule-providers", {}).items()}
            if self.fail_reloads:
                self.fail_reloads -= 1
                raise ValueError("Mihomo reload failed")
            return None
        if (method, path) == ("PUT", "/providers/rules/via-nx"):
            self.runtime["via-nx"] = yaml.safe_load(self.path.read_bytes())["payload"]
            return None
        self.fail(f"Unexpected controller request {method} {path}")

    def plan(self, **changes):
        return mihomo.handle("mihomo.provider.preview", {**self.proposal, **changes}, self.policy)

    def create(self):
        plan = self.plan()
        self.assertEqual(plan["summary"]["position"], 2)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse(self.path.exists())
        return mihomo.handle("mihomo.provider.apply", {
            **self.proposal, "revision": plan["revision"],
        }, self.policy)

    def rollback(self, receipt):
        return mihomo.handle("mihomo.rollback", {"token": receipt["token"]}, self.policy)

    def test_create_append_then_rollback_preserves_existing_yaml_and_runtime(self):
        original = yaml.safe_load(self.original)
        receipt = self.create()
        created = yaml.safe_load(self.config.read_bytes())
        self.assertEqual(created["proxy-groups"], original["proxy-groups"])
        self.assertEqual(created["tun"], original["tun"])
        self.assertEqual(created["rules"], ["DOMAIN,special.test,PROXY", "RULE-SET,via-nx,NX-VPN", "MATCH,DIRECT"])
        self.assertEqual(created["dns"]["fake-ip-filter"], [
            "DOMAIN,special.test,real-ip", "RULE-SET,via-nx,fake-ip", "MATCH,real-ip",
        ])
        self.assertIn(b"name: PROXY # preserve the exit order", self.config.read_bytes())
        inventory = mihomo.handle("mihomo.inventory", {}, self.policy)
        self.assertEqual(inventory["provider_create_groups"], ["DIRECT", "PROXY", "NX-VPN"])
        self.assertTrue(inventory["provider_create_fake_ip"])
        self.assertEqual(inventory["providers"][0]["rules"], ["DOMAIN,one.example"])
        add = {"provider": "via-nx", "domain": "two.example", "domain_type": "DOMAIN-SUFFIX"}
        preview = mihomo.handle("mihomo.domain.preview", add, self.policy)
        appended = mihomo.handle("mihomo.domain.apply", {**add, "revision": preview["revision"]}, self.policy)
        self.assertEqual(self.runtime["via-nx"], ["DOMAIN,one.example", "DOMAIN-SUFFIX,two.example"])
        with self.assertRaisesRegex(ValueError, "Roll back changes"):
            self.rollback(receipt)
        self.assertTrue(self.rollback(appended)["rolled_back"])
        self.assertTrue(self.rollback(receipt)["rolled_back"])
        self.assertEqual(self.live, original)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse(self.path.exists())
        self.assertFalse((self.state / "created-rule-providers.json").exists())

    def test_create_rejects_existing_name_unknown_target_and_disabled_policy(self):
        with self.assertRaisesRegex(ValueError, "approved Mihomo target"):
            self.plan(group="other")
        self.path.parent.mkdir(mode=0o700)
        self.path.write_bytes(b"payload: []\n")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.plan()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.policy["allow_rule_provider_create"] = False
        with self.assertRaisesRegex(ValueError, "outside the host policy"):
            self.plan()

    def test_failed_reload_automatically_restores_original_config(self):
        self.fail_reloads = 1
        with self.assertRaisesRegex(ValueError, "previous configuration restored"):
            self.create()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse(self.path.exists())
        self.assertFalse((self.state / "created-rule-providers.json").exists())
        self.assertEqual(self.runtime, {})

    def test_unapproved_provider_names_cannot_share_created_provider_path(self):
        for key in ("rule-providers", "proxy-providers"):
            with self.subTest(key=key):
                document = yaml.safe_load(self.original)
                document[key] = {"operator": {"path": "./nx-network-admin-rules/../nx-network-admin-rules/via-nx.yaml"}}
                self.config.write_bytes(yaml.safe_dump(document).encode())
                with self.assertRaisesRegex(ValueError, "already exists"):
                    self.plan()
        self.assertFalse(self.path.exists())

    def test_disabled_dns_cannot_be_offered_as_a_fake_ip_rule_target(self):
        self.config.write_bytes(self.original.replace(b"  enable: true\n  enhanced-mode", b"  enable: false\n  enhanced-mode"))
        inventory = mihomo.handle("mihomo.inventory", {}, self.policy)
        self.assertFalse(inventory["provider_create_fake_ip"])
        with self.assertRaisesRegex(ValueError, "DNS rule mode"):
            self.plan()

    def test_competing_file_with_same_payload_is_not_removed(self):
        self.path.parent.mkdir(mode=0o700)
        original_store = mihomo._store_transaction
        expected = mihomo._provider_bytes(["DOMAIN,one.example"])

        def store(transaction, *, begin=False):
            original_store(transaction, begin=begin)
            if begin:
                self.path.write_bytes(expected)

        with patch.object(mihomo, "_store_transaction", side_effect=store):
            with self.assertRaisesRegex(ValueError, "previous configuration restored"):
                self.create()
        self.assertEqual(self.path.read_bytes(), expected)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.reload_count, 0)

    def test_precommit_selector_drift_is_not_reverted(self):
        def validate(_binary, config, _home):
            if config.parent.name.startswith(".nx-rule-validation-"):
                self.selected = "[NX external] other"

        with patch.object(mihomo, "_validate_config", side_effect=validate):
            with self.assertRaisesRegex(ValueError, "previous configuration restored"):
                self.create()
        self.assertEqual(self.selected, "[NX external] other")
        self.assertEqual(self.reload_count, 0)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse(self.path.exists())


class ExistingMihomoSubscriptionsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.config = self.home / "config.yaml"
        self.original = b"""# Existing gateway
mode: rule
tun:
  enable: true
  auto-route: true
proxies:
  - {name: static, type: http, server: example.net, port: 8080}
proxy-providers:
  operator:
    type: file
    path: ./original.yaml
# Keep existing policy comments
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT, static]
    use: [operator]
  - {name: Other, type: select, proxies: [DIRECT]}
rules:
  - MATCH,PROXY
"""
        self.config.write_bytes(self.original)
        self.config.chmod(0o600)
        self.state = self.home / "state"
        self.selected = "static"
        self.reload_count = 0
        self.fail_reloads = 0
        self.providers = {}
        self.policy = {
            "config": str(self.config), "binary": str(self.home / "mihomo"),
            "controller": {"address": "127.0.0.1:9090"}, "subscription_groups": ["PROXY"],
        }
        self.proposal = {
            "action": "upsert", "name": "fixture", "route": "vpn",
            "url": "https://example.net/subscription?token=synthetic-secret",
        }
        for replacement in (
            patch.object(mihomo, "STATE_DIR", self.state),
            patch.object(mihomo, "_adopted_live_config"),
            patch.object(mihomo, "_validate_config"),
            patch.object(mihomo, "_controller_request", side_effect=self.controller),
            patch.object(mihomo, "_systemctl", return_value=SimpleNamespace(stdout=b"active")),
        ):
            replacement.start()
            self.addCleanup(replacement.stop)

    def controller(self, _controller, method, path, body=None):
        proxy = {"type": "Selector", "now": self.selected,
                 "all": ["DIRECT", "static", "[NX fixture] fixture-proxy"]}
        if (method, path) == ("GET", "/proxies"):
            return {"proxies": {"PROXY": proxy}}
        if (method, path) == ("GET", "/proxies/PROXY"):
            return proxy
        if (method, path) == ("PUT", "/configs?force=false"):
            self.assertEqual(body, b"{}")
            self.reload_count += 1
            if self.fail_reloads:
                self.fail_reloads -= 1
                raise ValueError("Mihomo reload failed")
            self.selected = "DIRECT"
            self.providers = {
                name: {"vehicleType": "File", "proxies": [{"type": "Http", "name": "[NX fixture] fixture-proxy"}]}
                for name in yaml.safe_load(self.config.read_bytes()).get("proxy-providers", {})
            }
            return None
        if (method, path) == ("PUT", "/proxies/PROXY"):
            self.selected = json.loads(body)["name"]
            return None
        if (method, path) == ("GET", "/providers/proxies"):
            return {"providers": self.providers}
        self.fail(f"Unexpected request: {method} {path}")

    def apply_subscription(self):
        plan = mihomo.handle("mihomo.subscription.preview", self.proposal, self.policy)
        self.assertNotIn("synthetic-secret", json.dumps(plan))
        self.assertEqual(self.config.read_bytes(), self.original)
        with patch.object(mihomo, "_download_subscription", return_value=b"fixture-payload"):
            return mihomo.handle("mihomo.subscription.apply", {
                **self.proposal, "revision": plan["revision"],
            }, self.policy)

    def test_adopted_provider_preserves_gateway_and_rollback_restores_original_bytes(self):
        result = self.apply_subscription()
        self.assertEqual(len(result["state_fingerprint"]), 64)
        self.assertEqual(self.selected, "static")
        current = yaml.safe_load(self.config.read_bytes())
        original = yaml.safe_load(self.original)
        provider = current["proxy-providers"].pop("nx-sub-fixture")
        self.assertEqual(current["proxy-groups"][0]["use"].pop(), "nx-sub-fixture")
        self.assertEqual(current, original)
        self.assertIn(b"# Keep existing policy comments", self.config.read_bytes())
        self.assertNotIn(b"synthetic-secret", self.config.read_bytes())
        payload = self.home / provider["path"]
        self.assertEqual(payload.read_bytes(), b"fixture-payload")
        self.assertEqual(payload.stat().st_mode & 0o777, 0o600)
        rows = mihomo.handle("mihomo.inventory", {}, self.policy)["subscriptions"]
        self.assertEqual(rows, [{"name": "fixture", "exits": ["Http 1"], "exit_count": 1}])
        mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.selected, "static")
        self.assertEqual(self.reload_count, 2)

    def test_adopted_reload_failure_restores_persistent_and_runtime_state(self):
        self.fail_reloads = 1
        with self.assertRaisesRegex(ValueError, "previous profile restored"):
            self.apply_subscription()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(self.selected, "static")
        self.assertEqual(self.reload_count, 2)

    def test_adopted_subscription_rejects_external_selector_changes_before_rollback(self):
        result = self.apply_subscription()
        self.selected = "DIRECT"
        candidate = self.config.read_bytes()
        with self.assertRaisesRegex(ValueError, "selector change"):
            mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
        self.assertEqual(self.config.read_bytes(), candidate)
        self.assertEqual(self.selected, "DIRECT")

    def test_select_an_adopted_exit_and_rollback_without_reloading_configuration(self):
        self.apply_subscription()
        args = {"action": "select", "name": "fixture", "group": "PROXY", "exit": 1}
        config = self.config.read_bytes()
        plan = mihomo.handle("mihomo.subscription.preview", args, self.policy)
        self.assertEqual(plan["summary"]["exit_label"], "Http 1")
        self.assertNotIn("fixture-proxy", json.dumps(plan))
        result = mihomo.handle("mihomo.subscription.apply", {**args, "revision": plan["revision"]}, self.policy)
        self.assertEqual(self.selected, "[NX fixture] fixture-proxy")
        self.assertNotIn("fixture-proxy", json.dumps(result))
        mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
        self.assertEqual(self.selected, "static")
        self.assertEqual(self.reload_count, 1)
        self.assertEqual(self.config.read_bytes(), config)

    def test_external_config_changes_make_adopted_preview_stale(self):
        plan = mihomo.handle("mihomo.subscription.preview", self.proposal, self.policy)
        modified = self.original + b"# operator adjustment\n"
        self.config.write_bytes(modified)
        with patch.object(mihomo, "_download_subscription") as download:
            with self.assertRaisesRegex(ValueError, "stale"):
                mihomo.handle("mihomo.subscription.apply", {**self.proposal, "revision": plan["revision"]}, self.policy)
        download.assert_not_called()
        self.assertEqual(self.config.read_bytes(), modified)


class DedicatedSubscriptionTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.config = self.home / "config.yaml"
        self.state = self.home / "state"
        self.proxy_block = b"""  - name: PROXY  # working route
    type: fallback
    proxies: [DIRECT, primary, secondary]
    url: https://example.net/generate_204
    interval: 300
"""
        self.original = (
            b"# Existing operator settings\nmode: rule\ntun: {enable: true}\n"
            b"proxy-groups:\n" + self.proxy_block +
            b"  - {name: Operator, type: select, proxies: [DIRECT, secondary]}\n"
            b"# Keep this rule and the ordering of existing groups\nrules: ['MATCH,PROXY']\n"
        )
        self.config.write_bytes(self.original)
        self.config.chmod(0o600)
        self.policy = {
            "config": str(self.config), "binary": str(self.home / "mihomo"),
            "controller": {"address": "127.0.0.1:9090"}, "subscription_select_group": "NX-VPN",
        }
        self.upsert = {"action": "upsert", "name": "fixture", "route": "vpn",
                       "url": "https://example.net/fixtures?token=synthetic-test"}
        self.live = yaml.safe_load(self.original)
        self.selected = {"Operator": "secondary"}
        self.reload_count = 0
        self.put_paths = []
        for replacement in (
            patch.object(mihomo, "STATE_DIR", self.state),
            patch.object(mihomo, "_adopted_live_config"),
            patch.object(mihomo, "_validate_config"),
            patch.object(mihomo, "_controller_request", side_effect=self.controller),
            patch.object(mihomo, "_systemctl", return_value=SimpleNamespace(stdout=b"active")),
            patch.object(mihomo, "_download_subscription", return_value=b"fixture-payload"),
        ):
            replacement.start()
            self.addCleanup(replacement.stop)

    def controller(self, _, method, path, body=None):
        providers = {
            name: {"vehicleType": "File", "proxies": [{"type": "Http", "name": "[NX fixture] hidden-exit"}]}
            for name in self.live.get("proxy-providers", {})
        }
        proxies = {}
        for group in self.live["proxy-groups"]:
            name = group["name"]
            available = group.get("proxies", []) + [
                row["name"] for provider in group.get("use", []) for row in providers[provider]["proxies"]
            ]
            now = self.selected.get(name)
            if group["type"] == "fallback":
                proxies[name] = {"type": "Fallback", "now": available[0], "all": available}
                continue
            proxies[name] = {"type": "Selector", "now": now if now in available else available[0], "all": available}
        if (method, path) == ("GET", "/proxies"):
            return {"proxies": proxies}
        if (method, path) == ("GET", "/providers/proxies"):
            return {"providers": providers}
        if (method, path) == ("PUT", "/configs?force=false"):
            self.reload_count += 1
            self.live = yaml.safe_load(self.config.read_bytes())
            return None
        if path.startswith("/proxies/"):
            name = path.removeprefix("/proxies/")
            if method == "GET":
                return proxies[name]
            if method == "PUT":
                self.put_paths.append(path)
                self.assertEqual(proxies[name]["type"], "Selector")
                target = json.loads(body)["name"]
                self.assertIn(target, proxies[name]["all"])
                self.selected[name] = target
                return None
        self.fail(f"Unexpected controller request: {method} {path}")

    def preview(self, args):
        return mihomo.handle("mihomo.subscription.preview", args, self.policy)

    def apply(self, args):
        preview = self.preview(args)
        self.assertNotIn("synthetic-test", json.dumps(preview))
        return mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)

    def rollback(self, result):
        mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)

    def inventory(self):
        return mihomo.handle("mihomo.inventory", {}, self.policy)

    def test_group_is_owned_without_touching_fallback_then_select_delete_and_rollback(self):
        self.assertEqual(self.inventory()["subscription_groups"], ["NX-VPN"])
        self.assertFalse(self.inventory()["subscription_dedicated_ready"])
        upsert = self.apply(self.upsert)
        document = yaml.safe_load(self.config.read_bytes())
        providers = document.pop("proxy-providers")
        group = document["proxy-groups"].pop()
        self.assertEqual(group, {"name": "NX-VPN", "type": "select", "proxies": ["PROXY"], "use": ["nx-sub-fixture"]})
        self.assertEqual(set(providers), {"nx-sub-fixture"})
        self.assertEqual(document, yaml.safe_load(self.original))
        self.assertIn(self.proxy_block, self.config.read_bytes())
        self.assertEqual(self.inventory()["subscription_dedicated_selection"], "PROXY")
        self.assertTrue(self.inventory()["subscription_dedicated_ready"])

        selector = self.apply({"action": "select", "name": "fixture", "group": "NX-VPN", "exit": 1})
        self.assertEqual(self.inventory()["subscription_dedicated_selection"], "VPN: fixture")
        self.assertNotIn("hidden-exit", json.dumps(self.inventory()))
        with self.assertRaisesRegex(ValueError, "Return .* to PROXY"):
            self.preview({"action": "delete", "name": "fixture"})
        config_with_subscription = self.config.read_bytes()
        fallback_args = {"action": "fallback", "group": "NX-VPN"}
        self.assertEqual(self.preview(fallback_args)["summary"]["exit_label"], "PROXY")
        fallback = self.apply(fallback_args)
        self.assertEqual(self.inventory()["subscription_dedicated_selection"], "PROXY")
        self.assertEqual(self.config.read_bytes(), config_with_subscription)
        self.assertEqual(self.reload_count, 1)
        self.rollback(fallback)
        self.assertEqual(self.inventory()["subscription_dedicated_selection"], "VPN: fixture")
        self.rollback(selector)
        self.assertEqual(self.inventory()["subscription_dedicated_selection"], "PROXY")

        removed = self.apply({"action": "delete", "name": "fixture"})
        self.assertTrue(self.inventory()["subscription_dedicated_ready"])
        self.assertEqual(self.inventory()["subscriptions"], [])
        self.assertEqual(yaml.safe_load(self.config.read_bytes())["proxy-groups"][-1]["proxies"], ["PROXY"])
        self.assertIn(self.proxy_block, self.config.read_bytes())
        self.rollback(removed)
        self.assertEqual(self.config.read_bytes(), config_with_subscription)
        self.rollback(upsert)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertFalse((self.state / "subscriptions.json").exists())
        self.assertTrue(all(path == "/proxies/NX-VPN" for path in self.put_paths))

    def test_ordered_failover_is_opt_in_preserves_proxy_and_rolls_back(self):
        self.apply({**self.upsert, "name": "z-first"})
        legacy = self.config.read_bytes()
        migration = self.apply({**self.upsert, "name": "a-second", "automatic": True})
        groups = yaml.safe_load(self.config.read_bytes())["proxy-groups"]
        named = {group["name"]: group for group in groups}
        self.assertEqual(named["NX-VPN"]["type"], "fallback")
        self.assertEqual(named["NX-VPN"]["proxies"], ["NX-VPN-SUBSCRIPTIONS", "PROXY"])
        self.assertEqual(named["NX-VPN-SUBSCRIPTIONS"]["use"], ["nx-sub-z-first", "nx-sub-a-second"])
        self.assertIn(self.proxy_block, self.config.read_bytes())
        self.assertEqual(yaml.safe_load(self.config.read_bytes())["rules"], yaml.safe_load(legacy)["rules"])
        self.assertTrue(self.inventory()["subscription_automatic"])
        two = self.config.read_bytes()
        added = self.apply({**self.upsert, "name": "m-third", "automatic": True})
        groups = yaml.safe_load(self.config.read_bytes())["proxy-groups"]
        self.assertEqual(groups[-1]["use"], ["nx-sub-z-first", "nx-sub-a-second", "nx-sub-m-third"])
        self.rollback(added)
        self.assertEqual(self.config.read_bytes(), two)
        self.rollback(migration)
        self.assertEqual(self.config.read_bytes(), legacy)

    def test_flow_yaml_retains_existing_proxy_bytes_and_rule_order(self):
        fallback = b'{"name": "PROXY","type":"fallback", "proxies":["DIRECT"],"interval":300}'
        fixture = b'{"rules": ["MATCH,PROXY"],"proxy-groups":[' + fallback + b'],}\n'
        document = yaml.safe_load(fixture)
        self.config.write_bytes(fixture)
        self.live = document
        result = self.apply(self.upsert)
        actual = self.config.read_bytes()
        self.assertIn(fallback, actual)
        self.assertEqual(yaml.safe_load(actual)["rules"], document["rules"])
        self.rollback(result)
        self.assertEqual(self.config.read_bytes(), fixture)

    def test_existing_nx_vpn_collision_is_rejected_before_download(self):
        conflict = self.original.replace(b"  - {name: Operator", b"  - {name: NX-VPN")
        self.config.write_bytes(conflict)
        with self.assertRaisesRegex(ValueError, "already exists outside"):
            self.preview(self.upsert)
        self.assertEqual(self.config.read_bytes(), conflict)
        self.assertFalse((self.state / "subscriptions.json").exists())

    def test_wrong_fallback_and_mixed_policy_are_rejected(self):
        altered = self.original.replace(b"type: fallback", b"type: select")
        self.config.write_bytes(altered)
        with self.assertRaisesRegex(ValueError, "existing PROXY fallback"):
            self.preview(self.upsert)
        self.config.write_bytes(self.original)
        self.live = yaml.safe_load(altered)
        with self.assertRaisesRegex(ValueError, "Running Mihomo must use PROXY"):
            self.preview(self.upsert)
        self.policy["subscription_groups"] = ["Operator"]
        with self.assertRaisesRegex(ValueError, "Dedicated subscription group policy"):
            self.preview(self.upsert)


class MihomoInstallerTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.binary = self.root / "mihomo"
        self.config = self.root / "etc" / "config.yaml"
        self.provider = self.config.parent / "rules" / "nx-network-admin.yaml"
        self.unit = self.root / "mihomo.service"
        self.runtime = self.root / "run"
        self.policy = {"allow_install": True}
        self.start_failed = False
        self.service_active = False
        resources = patch.multiple(
            mihomo, MANAGED_BINARY=self.binary, MANAGED_CONFIG=self.config,
            MANAGED_PROVIDER=self.provider, MANAGED_UNIT=self.unit, MANAGED_RUNTIME=self.runtime,
            MANAGED_HOME=self.runtime, STATE_DIR=self.root / "state",
        )
        resources.start()
        self.addCleanup(resources.stop)
        for name, kwargs in {
            "_check_install_platform": {"return_value": mihomo.ASSETS["x86_64"]},
            "_download_binary": {"return_value": b"pinned-binary-fixture"},
            "_version": {"return_value": "v1.19.34"},
            "_validate_config": {},
            "_systemctl": {"side_effect": self.systemctl},
            "_installed_health": {"side_effect": self.health},
        }.items():
            patcher = patch.object(mihomo, name, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def systemctl(self, *args, **kwargs):
        if args == ("show", "--property=LoadState", "--value", "mihomo.service"):
            return SimpleNamespace(stdout=b"not-found\n")
        if args == ("enable", "--now", "mihomo.service"):
            self.service_active = True
        elif args in {
            ("disable", "--now", "mihomo.service"), ("stop", "mihomo.service")
        }:
            self.service_active = False
        elif args == ("is-active", "mihomo.service"):
            return SimpleNamespace(stdout=b"active\n" if self.service_active else b"inactive\n")
        elif args not in {("daemon-reload",), ("disable", "mihomo.service")}:
            self.fail(f"Unexpected systemctl arguments {args}")

    def health(self):
        if self.start_failed:
            raise ValueError("Startup fixture failure")
        self.assertTrue(self.service_active)
        self.assertEqual(self.config.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.provider.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o644)

    def preview(self):
        return mihomo.handle("mihomo.install.preview", {}, self.policy)

    def apply(self):
        return mihomo.handle("mihomo.install.apply", {"revision": self.preview()["revision"]}, self.policy)

    def test_installs_under_root_umask_is_idempotent_and_rolls_back(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        applied = self.apply()
        self.assertTrue(self.service_active)
        self.assertTrue(self.binary.exists())
        self.assertEqual(self.apply()["changed"], False)
        inventory = mihomo.handle("mihomo.inventory", {}, self.policy)
        self.assertEqual(inventory["providers"][0]["rules"], ["DOMAIN,example.com"])
        mihomo.handle("mihomo.rollback", {"token": applied["token"]}, self.policy)
        self.assertFalse(self.service_active)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.config.parent.exists())

    def test_startup_failure_removes_staged_files(self):
        self.start_failed = True
        with self.assertRaisesRegex(ValueError, "restored"):
            self.apply()
        self.assertFalse(self.service_active)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.config.parent.exists())

    def test_preexisting_install_is_never_adopted(self):
        self.binary.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "existing"):
            self.preview()
        self.assertEqual(self.binary.read_bytes(), b"existing")

    def test_install_rollback_refuses_later_provider_changes(self):
        applied = self.apply()
        self.provider.write_text("payload:\n  - DOMAIN,example.org\n")
        with self.assertRaisesRegex(ValueError, "drift"):
            mihomo.handle("mihomo.rollback", {"token": applied["token"]}, self.policy)
        self.assertTrue(self.service_active)
        self.assertTrue(self.unit.exists())

    def test_subscription_route_refresh_and_rollback_keep_source_private(self):
        self.apply()
        original = self.config.read_bytes()
        source = "https://subscriptions.example/export?token=private-fixture"
        payload = b"ss://fixture"
        with (
            patch.object(mihomo, "_download_subscription", return_value=payload) as download,
            patch.object(mihomo, "_reload_subscriptions"),
            patch.object(mihomo, "_validate_subscription_candidate"),
            patch.object(mihomo, "_subscription_exits", return_value={"travel": ["Shadowsocks 1"]}),
        ):
            args = {"name": "travel", "action": "upsert", "url": source, "route": "vpn"}
            preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
            self.assertNotIn("private-fixture", json.dumps(preview))
            self.assertEqual(self.config.read_bytes(), original)
            added = mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)
            self.assertNotIn("private-fixture", json.dumps(added))
            self.assertEqual(self.config.read_bytes(), original)
            active = self.config.parent / "nx-network-admin-subscriptions.json"
            effective = json.loads(active.read_bytes())
            self.assertEqual(effective["rules"], ["RULE-SET,nx-network-admin,NX-VPN", "MATCH,DIRECT"])
            self.assertEqual(effective["proxy-groups"][0]["empty-fallback"], "REJECT")
            inventory = mihomo.handle("mihomo.inventory", {}, self.policy)
            self.assertEqual(inventory["route"], "vpn")
            self.assertEqual(inventory["subscriptions"], [{"name": "travel", "exits": ["Shadowsocks 1"], "exit_count": 1}])
            self.assertNotIn("private-fixture", json.dumps(inventory))
            state = self.root / "state" / "subscriptions.json"
            self.assertEqual(state.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(state.read_bytes())["subscriptions"]["travel"]["url"], source)

            args = {"action": "route", "route": "direct"}
            preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
            result = mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)
            self.assertEqual(json.loads(active.read_bytes())["rules"], ["RULE-SET,nx-network-admin,DIRECT", "MATCH,DIRECT"])
            with self.assertRaisesRegex(ValueError, "drift"):
                mihomo.handle("mihomo.rollback", {"token": added["token"]}, self.policy)
            mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)
            self.assertEqual(json.loads(active.read_bytes())["rules"], effective["rules"])

            download.return_value = b"ss://updated-fixture"
            args = {"action": "refresh", "name": "travel"}
            preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
            result = mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)
            self.assertTrue(result["changed"])
            download.assert_called_with(source)
            mihomo.handle("mihomo.rollback", {"token": result["token"]}, self.policy)

            args = {"action": "delete", "name": "travel"}
            preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
            mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)
            self.assertFalse(active.exists())
            self.assertEqual(mihomo.handle("mihomo.inventory", {}, self.policy)["route"], "direct")

    def test_private_subscription_dns_is_rejected_before_an_https_request(self):
        self.apply()
        args = {"name": "travel", "action": "upsert", "url": "https://subscriptions.example/private"}
        preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]
        with (
            patch.object(socket, "getaddrinfo", return_value=addresses),
            patch.object(socket, "create_connection", side_effect=AssertionError("unexpected HTTPS connection")),
            self.assertRaisesRegex(ValueError, "public"),
        ):
            mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)

    def test_subscription_preview_accepts_alternate_https_port(self):
        self.apply()
        source = "https://subscriptions.example:8443/export?token=private-fixture"
        preview = mihomo.handle("mihomo.subscription.preview", {"name": "test", "action": "upsert", "url": source}, self.policy)
        self.assertEqual(preview["summary"]["route"], "direct")
        self.assertNotIn("private-fixture", json.dumps(preview))

    def test_failed_subscription_reload_restores_and_reactivates_default_profile(self):
        self.apply()
        original = self.config.read_bytes()
        args = {"name": "test", "action": "upsert", "url": "https://subscriptions.example/fixture", "route": "vpn"}
        preview = mihomo.handle("mihomo.subscription.preview", args, self.policy)
        active = self.config.parent / "nx-network-admin-subscriptions.json"

        def reload(state):
            if state["route"] == "vpn":
                self.assertTrue(active.exists())
                raise ValueError("fixture startup failed")
            self.assertFalse(active.exists())

        with (
            patch.object(mihomo, "_download_subscription", return_value=b"ss://fixture"),
            patch.object(mihomo, "_validate_subscription_candidate"),
            patch.object(mihomo, "_reload_subscriptions", side_effect=reload),
            self.assertRaisesRegex(ValueError, "restored"),
        ):
            mihomo.handle("mihomo.subscription.apply", {**args, "revision": preview["revision"]}, self.policy)
        self.assertFalse((self.root / "state" / "pending").exists())
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(mihomo.handle("mihomo.inventory", {}, self.policy)["subscriptions"], [])


if __name__ == "__main__":
    unittest.main()
