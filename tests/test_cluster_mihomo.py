import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from host import cluster_mihomo as transfer
from host import mihomo


class ClusterMihomoTests(unittest.TestCase):
    def profile(self):
        return {
            "format": 1,
            "version": mihomo.RELEASE,
            "route": "vpn",
            "rules": ["DOMAIN,example.com", "IP-CIDR,1.2.3.4/32,no-resolve"],
            "subscriptions": {
                "fixture": {
                    "url": "https://subscriptions.example.com/list?k=fixture-key",
                    "payload": base64.b64encode(b"proxies: []\n").decode("ascii"),
                },
            },
        }

    def test_profile_preserves_subscription_bytes_and_original_url(self):
        expected = self.profile()
        profile, state, payloads = transfer.decode_profile(transfer.encoded_profile(expected))
        self.assertEqual(profile, expected)
        self.assertEqual(state["route"], "vpn")
        self.assertEqual(state["subscriptions"]["fixture"]["url"], expected["subscriptions"]["fixture"]["url"])
        self.assertEqual(payloads, {mihomo._digest(b"proxies: []\n"): b"proxies: []\n"})

    def test_profile_preserves_failover_priority_across_cluster_transfer(self):
        expected = self.profile()
        expected["subscriptions"]["backup"] = expected["subscriptions"]["fixture"].copy()
        expected["failover_order"] = ["fixture", "backup"]
        _, state, _ = transfer.decode_profile(transfer.encoded_profile(expected))
        self.assertEqual(state["failover_order"], ["fixture", "backup"])
        expected["failover_order"] = ["fixture", "fixture"]
        with self.assertRaisesRegex(ValueError, "failover order"):
            transfer.decode_profile(transfer.encoded_profile(expected))

    def test_public_revision_exposes_no_payloads_or_urls(self):
        with patch.object(transfer, "read_profile", return_value=self.profile()):
            info = transfer.inspect_source()
        self.assertEqual(set(info), {"source_ready", "revision", "rules", "subscriptions", "route"})
        self.assertEqual(info["rules"], 2)
        self.assertEqual(info["subscriptions"], 1)
        self.assertNotIn("fixture-key", json.dumps(info))

    def test_profile_rejects_noncanonical_rule_or_missing_payload(self):
        invalid = self.profile()
        invalid["rules"] = ["DOMAIN,example.com ", "DOMAIN,example.com"]
        with self.assertRaises(ValueError):
            transfer.decode_profile(transfer.encoded_profile(invalid))
        invalid = self.profile()
        invalid["subscriptions"]["fixture"]["payload"] = "not base64"
        with self.assertRaises(ValueError):
            transfer.decode_profile(transfer.encoded_profile(invalid))

    def test_seal_is_local_only(self):
        with patch.object(transfer, "seal") as seal:
            with self.assertRaisesRegex(ValueError, "local controller"):
                transfer.handle("cluster.mihomo.seal", {"certificate": "", "revision": ""}, {}, local=False)
            seal.assert_not_called()

    def test_rollback_refuses_drift_before_removing_any_files(self):
        with tempfile.TemporaryDirectory() as private:
            directory = Path(private).resolve()
            rule_file = directory / "rules.yaml"
            config = directory / "active.json"
            dropin = directory / "mihomo.service.d" / "90-nx-network-admin-subscriptions.conf"
            dropin.parent.mkdir()
            config.write_bytes(b"unexpected configuration")
            rule_file.write_bytes(b"original rule list")
            receipt = {
                "files": {config.name: mihomo._digest(b"generated configuration"), dropin.name: None},
                "rules": mihomo._digest(b"imported rule list"),
                "payloads": [],
            }
            transaction = {"files": {"provider": mihomo._digest(rule_file.read_bytes())}}
            with (
                patch.object(mihomo, "_install_paths", return_value={"provider": rule_file}),
                patch.object(mihomo, "_owned_manifest",
                             return_value={"version": mihomo.RELEASE, "files": transaction["files"]}),
                patch.object(mihomo, "_subscription_dropin", return_value=dropin),
                patch.object(transfer, "profile_paths", return_value={config: None, dropin: None}),
            ):
                with self.assertRaisesRegex(ValueError, "changed after the transfer"):
                    transfer.verify_owned_profile(receipt, transaction)
            self.assertEqual(config.read_bytes(), b"unexpected configuration")
            self.assertEqual(rule_file.read_bytes(), b"original rule list")
