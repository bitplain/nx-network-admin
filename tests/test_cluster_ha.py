import base64
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from host import cluster_ha


class ClusterHATest(unittest.TestCase):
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
