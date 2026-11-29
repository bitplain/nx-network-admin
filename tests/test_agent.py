import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[1] / "host" / "agent.py"
spec = importlib.util.spec_from_file_location("network_agent", MODULE)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class AgentPolicyTest(unittest.TestCase):
    def test_legacy_and_scoped_writes(self):
        self.assertFalse(agent.write_allowed({"writes_enabled": False}, "wg"))
        self.assertTrue(agent.write_allowed({"writes_enabled": True}, "wg"))
        self.assertTrue(agent.write_allowed({"writes_enabled": True}, "mihomo"))
        rules = {"writes_enabled": True, "write_scopes": ["wireguard"]}
        self.assertTrue(agent.write_allowed(rules, "wg"))
        self.assertFalse(agent.write_allowed(rules, "mihomo"))
        self.assertFalse(agent.write_allowed({"writes_enabled": True, "write_scopes": []}, "wg"))
        with self.assertRaises(ValueError):
            agent.write_allowed({"writes_enabled": True, "write_scopes": "wireguard"}, "wg")

    def test_observer_route_accepts_no_path_or_other_arguments(self):
        self.assertEqual(agent.validate(b'{"version":1,"op":"observer.inventory","args":{}}'),
                         ("observer.inventory", {}))
        with self.assertRaises(ValueError):
            agent.validate(b'{"version":1,"op":"observer.inventory","args":{"path":"/etc/shadow"}}')

    def test_snapshot_returns_only_public_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "status.json"
            path.write_text(json.dumps({
                "node": "apu-test", "vip": "192.0.2.10", "vip_owner": "local",
                "checked_at": "2026-11-29T14:00:00Z", "token": "test-private-value",
                "exits": [{"name": "exit", "status": "up", "delay_ms": 28, "token": "hidden"}],
                "events": [{"id": "a", "kind": "vip_acquired", "message": "VIP moved",
                            "at": "2026-11-29T14:00:00Z", "delivery": "sent", "token": "hidden"}],
            }), encoding="utf-8")
            path.chmod(0o600)
            with patch.object(agent, "OBSERVER_STATUS", path), patch.object(
                agent.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())
            ):
                payload = agent.observer_status()
                self.assertEqual(payload["vip_owner"], "local")
                self.assertEqual(payload["exits"][0]["delay_ms"], 28)
                self.assertEqual(payload["events"][0]["delivery"], "sent")
                self.assertNotIn("token", json.dumps(payload))
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    agent.observer_status()
