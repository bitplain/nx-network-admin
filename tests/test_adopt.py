import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from host import mihomo


INSTALL_SCRIPT = Path(__file__).resolve().parents[1] / "install.sh"


class InstallDetectionTest(unittest.TestCase):
    def setUp(self):
        script = INSTALL_SCRIPT.read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
        self.installer = {"__name__": "test_installer"}
        exec(compile(script, str(INSTALL_SCRIPT), "exec"), self.installer)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.home = root / "mihomo"
        self.binary = root / "bin/mihomo"
        self.binary.parent.mkdir()
        self.config = self.home / "config.yaml"
        self.secret = self.home / "controller-secret"
        self.unit = root / "mihomo.service"
        self.owner = root / "installation.json"
        self.policy = root / "policy.json"
        self.provider = self.home / "rules/nx-network-admin.yaml"
        self.wg_config = root / "wireguard/wg0.conf"
        self.wg_device = root / "wg0"
        self.service = {"LoadState": "not-found", "ActiveState": "inactive",
                        "FragmentPath": "", "MainPID": "0", "NeedDaemonReload": "no",
                        "DropInPaths": ""}
        self.processes = {}
        self.installer.update(
            MIHOMO_CONFIG=self.config, MIHOMO_SECRET=self.secret,
            MIHOMO_BINARIES=(self.binary,), MIHOMO_OWNER=self.owner,
            MIHOMO_RUNTIME=root / "run", MIHOMO_UNIT=self.unit,
            MIHOMO_PROVIDER=self.provider, HOST_POLICY=self.policy,
            WG_CONFIG=self.wg_config, WG_DEVICE=self.wg_device,
            systemd_properties=lambda: self.service,
            live_mihomo_processes=lambda: self.processes,
        )
        uid = patch.object(os, "geteuid", return_value=self.binary.parent.stat().st_uid)
        uid.start()
        self.addCleanup(uid.stop)

    def existing(self):
        self.home.mkdir()
        self.config.write_text("{}")
        self.secret.write_text("fixture-secret")
        self.secret.chmod(0o600)
        self.binary.write_bytes(b"test")
        self.binary.chmod(0o755)
        self.unit.write_text("[Service]")
        self.service.update(LoadState="loaded", ActiveState="active",
                            FragmentPath=str(self.unit), MainPID="9")
        self.processes[9] = (self.binary, [b"mihomo", b"-d", os.fsencode(self.home)])

    def detect(self):
        return self.installer["detect_mihomo"]()

    def test_fresh_requires_absence_of_artifacts_and_unit(self):
        self.assertEqual(self.detect()[0], "fresh")

    def test_read_only_install_does_not_grant_host_writes_or_install_mihomo(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.installer["existing_wireguard"] = lambda: True
            path, policy = self.installer["prepare_local_policy"](("fresh", None, None), root, root,
                                                                  read_only=True)
            self.assertEqual(json.loads(path.read_text()), policy)
            self.assertEqual(policy["wg"], {"interfaces": ["wg0"]})
            self.assertFalse(policy["writes_enabled"])
            self.assertEqual(policy["write_scopes"], [])
            self.assertFalse(policy["mihomo"]["allow_install"])

    def test_standby_bundle_contains_only_expected_public_release_files(self):
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp)
            (package / "host").mkdir()
            (package / "host/cluster.py").write_bytes(b"cluster")
            (package / "install-host.sh").write_bytes(b"#!/bin/sh\n")
            (package / "ignored").write_bytes(b"not a package member")
            raw = self.installer["cluster_bundle"](package)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
                self.assertEqual(set(archive.getnames()), {"host/cluster.py", "install-host.sh", "SHA256SUMS"})
                self.assertEqual(archive.getmember("install-host.sh").mode, 0o755)
                self.assertEqual(archive.getmember("host/cluster.py").mode, 0o644)
                sums = self.installer["checksum_entries"](archive.extractfile("SHA256SUMS").read())
                self.assertEqual(sums["host/cluster.py"], hashlib.sha256(b"cluster").hexdigest())
                self.assertEqual(sums["install-host.sh"], hashlib.sha256(b"#!/bin/sh\n").hexdigest())

    def test_malformed_ownership_marker_is_ambiguous(self):
        self.owner.write_text("{}")
        self.owner.chmod(0o600)
        self.assertEqual(self.detect()[0], "ambiguous")

    def test_recognizes_addon_owned_without_conflating_rule_edits(self):
        self.existing()
        self.secret.unlink()
        self.provider.parent.mkdir()
        self.provider.write_text("payload:\n- DOMAIN,modified.example\n")
        digest = self.installer["file_digest"]
        self.owner.write_text(json.dumps({"version": "v1.19.34", "files": {
            "binary": digest(self.binary), "config": digest(self.config),
            "unit": digest(self.unit), "provider": "a" * 64,
        }}))
        self.owner.chmod(0o600)
        self.processes[9] = (self.binary, [b"mihomo", b"-d", os.fsencode(self.installer["MIHOMO_RUNTIME"]),
                                           b"-f", os.fsencode(self.config)])
        self.assertEqual(self.detect()[0], "addon-managed")

        dropin = self.unit.with_suffix(".service.d") / "90-nx-network-admin-subscriptions.conf"
        self.service["DropInPaths"] = str(dropin)
        self.processes[9][1][-1] = os.fsencode(self.config.with_name("nx-network-admin-subscriptions.json"))
        validate = Mock()
        self.installer["validate_managed_overlay"] = validate
        self.assertEqual(self.detect()[0], "addon-managed")
        validate.assert_called_once_with()

        self.service["DropInPaths"] += " /etc/systemd/system/mihomo.service.d/unexpected.conf"
        self.assertEqual(self.detect()[0], "ambiguous")

    def test_recognizes_active_existing_config_and_binary(self):
        self.existing()
        self.assertEqual(self.detect(), ("existing", self.binary))

    def test_rejects_process_using_another_config(self):
        self.existing()
        self.processes[9][1].extend([b"-f", b"/another/config.yaml"])
        self.assertEqual(self.detect()[0], "ambiguous")

    def test_refuses_existing_policy_that_allows_managed_install(self):
        self.existing()
        self.policy.write_text('{"writes_enabled":true,"mihomo":{"allow_install":true}}')
        self.policy.chmod(0o600)
        with self.assertRaises(self.installer["InstallError"]):
            self.installer["local_install_preflight"]()

    def test_preserves_operator_policy_byte_for_byte_on_adopted_update(self):
        self.existing()
        raw = b'{"writes_enabled": true, "write_scopes": ["wireguard"], "mihomo": {"allow_install": false}}\n'
        self.policy.write_bytes(raw)
        self.policy.chmod(0o600)
        mode, _, policy = self.installer["local_install_preflight"]()
        self.assertEqual(mode, "existing")
        self.assertEqual(policy, json.loads(raw))
        self.assertEqual(self.policy.read_bytes(), raw)

    def test_rejects_insecure_secret_before_install(self):
        self.existing()
        self.secret.chmod(0o644)
        self.assertEqual(self.detect()[0], "ambiguous")

    def test_ambiguous_install_never_locks_or_stages_release(self):
        self.service["LoadState"] = "error"
        self.installer.update(parse_arguments=lambda: SimpleNamespace(uninstall=False, controller_only=False),
                              stage_release=Mock())
        with (patch.object(os, "geteuid", return_value=0),
              patch.object(os, "uname", return_value=SimpleNamespace(machine="x86_64")),
              patch.object(Path, "is_dir", return_value=True),
              patch("platform.freedesktop_os_release", return_value={"ID": "debian", "VERSION_ID": "13"}),
              patch.object(os, "open", side_effect=AssertionError("must not open the installer lock")),
              self.assertRaises(self.installer["InstallError"])):
            self.installer["main"]()
        self.installer["stage_release"].assert_not_called()

    def test_preset_policy_is_the_only_source_to_enable_mihomo_setup(self):
        should_install = self.installer["should_install_mihomo"]
        policy = {"writes_enabled": True, "write_scopes": None, "mihomo": {"allow_install": True}}
        args = SimpleNamespace(skip_mihomo=False)
        self.assertTrue(should_install(args, "fresh", policy))
        self.assertFalse(should_install(args, "addon-managed", policy))
        self.assertFalse(should_install(args, "existing", policy))
        policy["write_scopes"] = ["wireguard"]
        self.assertFalse(should_install(args, "fresh", policy))

    def test_accepts_only_root_only_canonical_wireguard_config_for_inventory(self):
        existing_wireguard = self.installer["existing_wireguard"]
        self.wg_config.parent.mkdir(mode=0o700)
        self.wg_config.write_text("[Interface]\n")
        self.wg_config.chmod(0o644)
        self.assertFalse(existing_wireguard())
        self.wg_config.chmod(0o600)
        self.assertTrue(existing_wireguard())


class AdoptPolicyTest(unittest.TestCase):
    def test_adopts_only_safe_directly_routed_providers_and_uses_loopback(self):
        from host import adopt
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            config = root / "config.yaml"
            secret = root / "controller-secret"
            provider = root / "apps.yaml"
            provider.write_text("payload:\n- DOMAIN,apps.example\n")
            secret.write_text("fixture-secret\n")
            secret.chmod(0o600)
            config.write_text(json.dumps({
                "external-controller": "0.0.0.0:9090",
                "secret": "fixture-secret",
                "mixed-port": 7890,
                "rule-providers": {
                    "apps": {"type": "file", "behavior": "classical", "path": "./apps.yaml"},
                    "unrouted": {"type": "file", "behavior": "classical", "path": "./unused.yaml"},
                    "web": {"type": "http", "behavior": "classical", "path": "./web.yaml"},
                    "ambiguous": {"type": "file", "behavior": "classical", "path": "./apps.yaml"},
                },
                "rules": [
                    "RULE-SET,apps,PROXY", "RULE-SET,web,DIRECT", "MATCH,DIRECT",
                    "RULE-SET,ambiguous,PROXY", "RULE-SET,ambiguous,DIRECT",
                ],
            }))
            responses = {
                "/version": {"version": "v1.19.34"},
                "/providers/rules": {"providers": {"apps": {
                    "vehicleType": "File", "behavior": "Classical", "ruleCount": 1,
                }}},
                "/rules": {"rules": [{"type": "RuleSet", "payload": "apps", "proxy": "PROXY"}]},
            }

            def controller(endpoint, method, route):
                self.assertEqual(endpoint["address"], "127.0.0.1:9090")
                self.assertEqual(endpoint["secret_file"], str(secret))
                self.assertEqual(method, "GET")
                return responses[route]

            with patch.object(mihomo, "_controller_request", side_effect=controller):
                policy = adopt.policy_for(config, secret, root / "mihomo", wg0=True)
            self.assertIs(policy["writes_enabled"], False)
            self.assertEqual(policy["write_scopes"], [])
            self.assertEqual(policy["wg"], {"interfaces": ["wg0"], "allow_new_interfaces": False})
            self.assertIs(policy["mihomo"]["allow_install"], False)
            self.assertEqual(policy["mihomo"]["providers"], {
                "apps": {"path": str(provider), "group": "PROXY"},
            })
            self.assertNotIn("fixture-secret", json.dumps(policy))


if __name__ == "__main__":
    unittest.main()
