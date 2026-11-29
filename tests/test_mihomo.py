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
