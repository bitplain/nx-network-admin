import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from host import cluster_ha, mihomo


class ClusterHATest(unittest.TestCase):
    def test_fake_ip_configuration_keeps_legacy_pool_and_scopes_source_aliases(self):
        settings = {"address": "10.88.0.1", "mode": "fake-ip"}
        for prepared, active, expected in (
            (False, False, mihomo.GATEWAY_FAKE_IP_RANGE),
            (True, False, mihomo.FAKEIP_STANDALONE_RANGE),
            (True, True, mihomo.GATEWAY_FAKE_IP_RANGE),
        ):
            with (patch.object(mihomo, "_supports_fakeip_ha", return_value=prepared),
                  patch.object(mihomo, "_fakeip_marker_active", return_value=active)):
                result = {}
                mihomo._managed_gateway_dns(result, settings)
                self.assertEqual(result["dns"]["fake-ip-range"], expected)

    def test_prepared_fake_ip_activation_and_rollback_preserve_owned_mihomo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            registry = root / "registry"
            registry.mkdir()
            marker = registry / "active"
            backup = registry / "before"
            binary = root / "mihomo"
            candidate = root / "patched"
            owner = root / "installation.json"
            receipt = root / "ha-receipt.json"
            ordinary = b"\x7fELF original test binary"
            patched = b"\x7fELF broker test binary"
            binary.write_bytes(ordinary)
            candidate.write_bytes(patched)
            digest = hashlib.sha256(patched).hexdigest()
            owner_raw = mihomo._json_bytes({"version": mihomo.RELEASE, "files": {
                "binary": hashlib.sha256(ordinary).hexdigest(),
            }})
            owner.write_bytes(owner_raw)
            claims = {"token": "1" * 32, "fakeip_kernel": digest, "replica": False}
            receipt.write_bytes(mihomo._json_bytes(claims))
            owner_profile = {"route": "direct", "subscriptions": {}}
            with (patch.multiple(cluster_ha, RECEIPT=receipt, FAKEIP_CONFIG=registry,
                                 FAKEIP_BACKUP=backup, FAKEIP_KERNEL=candidate,
                                 FAKEIP_BROKER=root / "broker", FAKEIP_DB=root / "database"),
                  patch.multiple(mihomo, MANAGED_BINARY=binary, STATE_DIR=root, FAKEIP_MARKER=marker),
                  patch.object(cluster_ha, "private_path", side_effect=lambda p, **kw: p.read_bytes()),
                  patch.object(cluster_ha, "write", side_effect=lambda p, data, *_: p.write_bytes(data)),
                  patch.object(cluster_ha, "checked"),
                  patch.object(cluster_ha, "remove_service"),
                  patch.object(mihomo, "_gateway_state", return_value={"dns": {"mode": "fake-ip"}}),
                  patch.object(mihomo, "_subscription_state", return_value=owner_profile),
                  patch.object(mihomo, "_validate_managed_installation"),
                  patch.object(mihomo, "_check_subscription_files"),
                  patch.object(mihomo, "_version", return_value=mihomo.RELEASE),
                  patch.object(mihomo, "_subscription_files", return_value={}),
                  patch.object(mihomo, "_reload_subscriptions") as reload_profile):
                self.assertEqual(cluster_ha.activate_fakeip(claims["token"]), {"activated": True})
                self.assertEqual(binary.read_bytes(), patched)
                self.assertEqual(marker.read_bytes(), b"active\n")
                self.assertEqual(json.loads(owner.read_bytes())["files"]["binary"], digest)
                cluster_ha.restore_fakeip(claims)
                self.assertEqual(binary.read_bytes(), ordinary)
                self.assertEqual(owner.read_bytes(), owner_raw)
                self.assertFalse(marker.exists())
                self.assertEqual(reload_profile.call_count, 2)

    def test_existing_cluster_preserves_mihomo_policy_and_scopes_wireguard(self):
        original = {
            "writes_enabled": False, "wg": {"interfaces": ["wg0", "wg-special"]},
            "mihomo": {"allow_install": False, "controller": {"address": "127.0.0.1:9090"},
                       "providers": {"existing": {"path": "/etc/mihomo/rules/existing.yaml"}},
                       "subscription_groups": ["PROXY"]},
        }
        pair = SimpleNamespace(interface="wg0", vip="192.168.123.10")
        with (patch.object(cluster_ha, "exists", return_value=True),
              patch.object(cluster_ha, "private_path", return_value=json.dumps(original).encode())):
            result = cluster_ha.adopted_policy(pair)
            self.assertEqual(result["wg"]["interfaces"], ["wg0"])
            self.assertEqual(result["wg"]["cluster_vip"], pair.vip)
            self.assertFalse(result["wg"]["allow_new_interfaces"])
            self.assertEqual(result["mihomo"], original["mihomo"])
            self.assertEqual(result["write_scopes"], ["wireguard", "mihomo"])
            pair.interface = "wg-other"
            with self.assertRaisesRegex(ValueError, "does not authorize"):
                cluster_ha.adopted_policy(pair)

    def test_existing_fake_ip_activates_via_dropin_and_rolls_back_original_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "existing.yml"
            config.write_bytes(b"routing options remain untouched")
            kernel = root / "mihomo-ha"
            kernel.write_bytes(b"\x7fELF staged signed kernel")
            backup = root / "backup"
            dropin = root / "mihomo.service.d" / "95-nx-network-admin-fakeip.conf"
            program = root / "active"
            program.mkdir()
            (program / "exe").symlink_to(kernel)
            policy = root / "policy.json"
            policy.write_bytes(b'{"mihomo":{}}')
            receipt = {"fakeip_kernel": hashlib.sha256(kernel.read_bytes()).hexdigest()}
            host = SimpleNamespace(config=config, home=root, controller={})
            argv = ["-d", str(root), "-f", str(config)]
            real_lstat = Path.lstat

            def test_lstat(path):
                found = real_lstat(path)
                return SimpleNamespace(st_mode=found.st_mode, st_uid=0) if path == dropin.parent else found

            with (patch.object(Path, "lstat", test_lstat),
                  patch.multiple(cluster_ha, FAKEIP_KERNEL=kernel, FAKEIP_BACKUP=backup,
                                 HOST_POLICY=policy, ADOPT_FAKEIP_UNIT=dropin),
                  patch.object(cluster_ha, "private_path", side_effect=lambda p, **kw: p.read_bytes()),
                  patch.object(cluster_ha, "write", side_effect=lambda p, data, *_: p.write_bytes(data)),
                  patch.object(cluster_ha, "adopt_mihomo_argv", return_value=(host, argv)),
                  patch.object(cluster_ha, "running_mihomo", return_value=program),
                  patch.object(cluster_ha, "checked") as system,
                  patch.object(mihomo, "_validate_config") as validate,
                  patch.object(mihomo, "_controller_request", return_value={"version": mihomo.RELEASE})):
                self.assertEqual(cluster_ha.activate_adopted_fakeip(receipt), {"activated": True})
                self.assertIn("ExecStart=\nExecStart=" + str(kernel) + " " + " ".join(argv), dropin.read_text())
                validate.assert_called_once_with(kernel, config, root)
                self.assertEqual(config.read_bytes(), b"routing options remain untouched")
                cluster_ha.restore_adopted_fakeip()
                self.assertFalse(dropin.exists())
                self.assertEqual(config.read_bytes(), b"routing options remain untouched")
                self.assertEqual(system.call_count, 4)

    def test_reciprocal_ssh_paths_keep_group_traverse_under_private_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "rpc"
            auth = home / ".ssh" / "authorized_keys"
            sudo_rule = root / "sudo-rule"
            key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"T" * 32).decode()
            user = SimpleNamespace(pw_uid=os.getuid() or 1234, pw_gid=os.getgid(), pw_dir=str(home), pw_shell="/bin/sh")
            before = os.umask(0o077)
            try:
                with (patch.multiple(cluster_ha, RPC_HOME=home, RPC_AUTH=auth, RPC_SUDO=sudo_rule),
                      patch.object(cluster_ha.pwd, "getpwnam", return_value=user),
                      patch.object(cluster_ha.os, "chown"), patch.object(cluster_ha, "checked"),
                      patch.object(cluster_ha, "write", side_effect=lambda path, data, *_: path.write_bytes(data))):
                    cluster_ha.reciprocal_access(key, "192.168.123.11")
            finally:
                os.umask(before)
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(auth.parent.stat().st_mode), 0o750)
            rule = auth.read_text()
            self.assertIn('from="192.168.123.11",restrict,command="/usr/bin/sudo -n /usr/local/sbin/nx-network-agent"', rule)
            self.assertTrue(rule.endswith(key + "\n"))


if __name__ == "__main__":
    unittest.main()
