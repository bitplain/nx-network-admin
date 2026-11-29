import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from host import mihomo


class ExistingFallbackTest(unittest.TestCase):
    def test_preview_apply_and_rollback_change_only_existing_group_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "config.yaml"
            raw = b"""mode: rule
proxies:
  - {name: one, type: http, server: 127.0.0.1, port: 50101}
  - {name: two, type: http, server: 127.0.0.1, port: 50102}
  - {name: amz, type: http, server: 127.0.0.1, port: 50103}
proxy-groups:
  - name: PROXY
    type: fallback
    proxies: # priorities
      - one
      - two
    interval: 30
  - {name: Operator, type: select, proxies: [DIRECT, two]}
rules: ['DOMAIN,example.com,PROXY', 'MATCH,DIRECT'] # keep
"""
            config.write_bytes(raw)
            runtime = {
                "PROXY": {"type": "Fallback", "all": ["one", "two"], "fixed": ""},
                "Operator": {"type": "Selector", "all": ["DIRECT", "two"], "now": "two"},
                **{name: {"type": "Http"} for name in ("one", "two", "amz")},
            }

            def controller(_, method, path, body=None):
                if method == "GET" and path == "/proxies":
                    return {"proxies": runtime}
                if method == "PUT" and path == "/configs?force=false":
                    runtime["PROXY"]["all"] = yaml.safe_load(config.read_bytes())["proxy-groups"][0]["proxies"]
                    runtime["Operator"]["now"] = "DIRECT"
                    return
                if method == "PUT" and path == "/proxies/Operator":
                    import json
                    runtime["Operator"]["now"] = json.loads(body)["name"]
                    return
                self.fail(f"Unexpected controller request: {method} {path}")

            policy = {"config": str(config), "controller": {"address": "127.0.0.1:9090"}}
            request = {"group": "PROXY", "members": ["one", "amz", "two"]}
            with (patch.object(mihomo, "STATE_DIR", root / "state"),
                  patch.object(mihomo, "_adopted_live_config"),
                  patch.object(mihomo, "_validate_config"),
                  patch.object(mihomo, "_controller_request", side_effect=controller)):
                with self.assertRaisesRegex(ValueError, "configured"):
                    mihomo.handle("mihomo.fallback.preview", {"group": "PROXY", "members": ["unknown"]}, policy)
                plan = mihomo.handle("mihomo.fallback.preview", request, policy)
                self.assertEqual(plan["summary"], {"group": "PROXY", "before": ["one", "two"], "after": request["members"]})
                self.assertEqual(config.read_bytes(), raw)
                config.write_bytes(raw + b"# operator change\n")
                with self.assertRaisesRegex(ValueError, "stale"):
                    mihomo.handle("mihomo.fallback.apply", dict(request, revision=plan["revision"]), policy)
                config.write_bytes(raw)
                job = mihomo.handle("mihomo.fallback.apply", dict(request, revision=plan["revision"]), policy)
                parsed = yaml.safe_load(config.read_bytes())
                self.assertEqual(parsed["proxy-groups"][0].pop("proxies"), request["members"])
                before = yaml.safe_load(raw)
                before["proxy-groups"][0].pop("proxies")
                self.assertEqual(parsed, before)
                self.assertIn(b"rules: ['DOMAIN,example.com,PROXY', 'MATCH,DIRECT'] # keep", config.read_bytes())
                self.assertEqual(runtime["Operator"]["now"], "two")
                mihomo.handle("mihomo.rollback", {"token": job["token"]}, policy)
                self.assertEqual(config.read_bytes(), raw)
                self.assertEqual(runtime["Operator"]["now"], "two")
