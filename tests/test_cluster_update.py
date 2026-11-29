"""Exercise replica trust checks with actual Ed25519 signatures."""

import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from host import cluster_update as update


PACKAGE = "nx-network-admin-linux-arm64"
TAG = "v0.1.8"


class SignedReplicaUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl")
        if not cls.openssl:
            raise unittest.SkipTest("OpenSSL is required for Ed25519 test vectors")
        if not subprocess.check_output([cls.openssl, "version"]).startswith(b"OpenSSL "):
            raise unittest.SkipTest("OpenSSL pkeyutl with Ed25519 is required")
        if subprocess.check_output([cls.openssl, "version"]).startswith(b"OpenSSL 1."):
            raise unittest.SkipTest("OpenSSL 3+ is required")
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.key = Path(cls.temp.name, "test-signing.key")
        subprocess.run([cls.openssl, "genpkey", "-algorithm", "ED25519", "-out", cls.key], check=True)
        public = subprocess.check_output([cls.openssl, "pkey", "-in", cls.key, "-pubout", "-outform", "DER"])
        cls.public = base64.b64encode(public[-32:]).decode("ascii")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        for target, replacement in (("RELEASE_PUBLIC_KEY", self.public), ("OPENSSL", self.openssl)):
            patch = mock.patch.object(update, target, replacement)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(update, "package_name", return_value=PACKAGE)
        patch.start()
        self.addCleanup(patch.stop)

    def signature(self, checksums):
        message = self.directory / "message"
        message.write_bytes(update.CHECKSUM_PREFIX + checksums)
        signature = subprocess.check_output([self.openssl, "pkeyutl", "-sign", "-rawin",
                                             "-inkey", self.key, "-in", message])
        return base64.b64encode(signature) + b"\n"

    def signed_files(self, *, manifest_version=TAG[1:]):
        files = {name: f"test file {name}\n".encode("ascii") for name in update.REQUIRED - update.SIDECARS}
        files["nx-addon.json"] = json.dumps({"slug": "nx-network-admin", "version": manifest_version}).encode()
        checksums = b"".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode("ascii")
                             for name, data in sorted(files.items()))
        return {**files, "SHA256SUMS": checksums, "SHA256SUMS.sig": self.signature(checksums)}

    def make_archive(self, files, *, link=False, suffix=b""):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in (PACKAGE, PACKAGE + "/host"):
                entry = tarfile.TarInfo(name + "/")
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            for name, data in files.items():
                entry = tarfile.TarInfo(f"{PACKAGE}/{name}")
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            if link:
                entry = tarfile.TarInfo(f"{PACKAGE}/host/untrusted.py")
                entry.type = tarfile.SYMTYPE
                entry.linkname = "/etc/passwd"
                archive.addfile(entry)
        encoded = gzip.compress(output.getvalue() + suffix)
        return encoded

    def verify(self, archive, tag=TAG):
        raw = self.directory / "candidate.gz"
        raw.write_bytes(archive)
        return update.verify_package(raw, self.directory, tag)

    def test_validated_installer_gets_only_pinned_archive_args(self):
        files = self.signed_files()
        archive = self.make_archive(files)
        binary = self.directory / "installed"
        binary.write_bytes(files["nx-network-admin"])
        calls = []

        def checked(*args, **kwargs):
            calls.append(args)
            if args[0] == "/bin/sh":
                self.assertEqual(Path(args[1]).read_bytes(), files["install.sh"])
                self.assertEqual(args[2:5], ("--version", TAG, "--binary-file"))
                self.assertEqual(Path(args[5]).read_bytes(), archive)
                self.assertEqual(args[6:], ("--sha256", hashlib.sha256(archive).hexdigest(), "--skip-mihomo"))
            return b""

        with (mock.patch.object(update, "authorize"),
              mock.patch.object(update, "installed_tag", side_effect=("v0.1.7", TAG)),
              mock.patch.object(update.cluster_ha, "ADMIN_BINARY", binary),
              mock.patch.object(update.cluster_ha, "checked", side_effect=checked)):
            reply = update.handle("cluster.update.install", {
                "version": TAG, "archive": base64.b64encode(archive).decode(),
            }, {}, local=False)
        self.assertEqual(reply, {"version": "0.1.8"})
        self.assertEqual(calls[1:], [
            ("systemctl", "is-active", "--quiet", "nx-network-admin.service"),
            ("systemctl", "is-active", "--quiet", "nx-network-admin-vip.service"),
        ])

    def test_tampered_installer_is_never_executed(self):
        files = self.signed_files()
        files["install.sh"] = b"changed after signing\n"
        archive = self.make_archive(files)
        with (mock.patch.object(update, "authorize"),
              mock.patch.object(update, "installed_tag", return_value="v0.1.7"),
              mock.patch.object(update, "install") as install,
              self.assertRaisesRegex(ValueError, "checksum mismatch")):
            update.handle("cluster.update.install", {
                "version": TAG, "archive": base64.b64encode(archive).decode(),
            }, {}, local=False)
        install.assert_not_called()

    def test_manifest_must_match_signed_requested_version(self):
        with self.assertRaisesRegex(ValueError, "manifest does not match"):
            self.verify(self.make_archive(self.signed_files(manifest_version="0.1.9")))

    def test_rejects_incorrect_signature(self):
        files = self.signed_files()
        files["SHA256SUMS.sig"] = base64.b64encode(b"x" * 64)
        with self.assertRaisesRegex(ValueError, "did not match the pinned developer key"):
            self.verify(self.make_archive(files))

    def test_rejects_unsigned_extra_file(self):
        files = self.signed_files()
        files["host/unlisted.py"] = b"not in the signed list"
        with self.assertRaisesRegex(ValueError, "cover the exact archive"):
            self.verify(self.make_archive(files))

    def test_rejects_link_before_install(self):
        with self.assertRaisesRegex(ValueError, "Unexpected replica archive file"):
            self.verify(self.make_archive(self.signed_files(), link=True))

    def test_rejects_hidden_trailing_data(self):
        with self.assertRaisesRegex(ValueError, "data after its end marker"):
            self.verify(self.make_archive(self.signed_files(), suffix=b"not permitted"))

    def test_same_version_retry_verifies_installed_digest_without_install(self):
        files = self.signed_files()
        binary = self.directory / "installed"
        binary.write_bytes(files["nx-network-admin"])
        args = {"version": TAG, "archive": base64.b64encode(self.make_archive(files)).decode()}
        with (mock.patch.object(update, "authorize"),
              mock.patch.object(update, "installed_tag", return_value=TAG),
              mock.patch.object(update.cluster_ha, "ADMIN_BINARY", binary),
              mock.patch.object(update.cluster_ha, "checked"),
              mock.patch.object(update, "install") as install):
            self.assertEqual(update.handle("cluster.update.install", args, {}, local=False), {"version": TAG[1:]})
            binary.write_bytes(b"other executable")
            with self.assertRaisesRegex(ValueError, "did not confirm"):
                update.handle("cluster.update.install", args, {}, local=False)
        install.assert_not_called()

    def test_rejects_downgrade_before_archive_decode(self):
        with (mock.patch.object(update, "authorize"),
              mock.patch.object(update, "installed_tag", return_value="v0.1.9"),
              mock.patch.object(update, "decode_package") as decode,
              self.assertRaisesRegex(ValueError, "downgrades")):
            update.handle("cluster.update.install", {"version": TAG, "archive": ""}, {}, local=False)
        decode.assert_not_called()


class ReplicaAuthorizationTests(unittest.TestCase):
    def test_requires_forced_ssh_and_root_replica_receipt(self):
        rules = {"cluster": {"allow_create": True}}
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "restricted cluster SSH identity"):
                update.authorize(rules, local=True)

        scope = {"SSH_ORIGINAL_COMMAND": "nx-network-agent-v1", "SUDO_USER": "nx-network-rpc"}
        receipt = mock.Mock()
        receipt.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
        config = {
            "read_only": True, "cluster": {"hosts": ["main", "standby"]},
            "hosts": [{"id": "main", "transport": "ssh", "user": "nx-network-rpc"},
                      {"id": "standby", "transport": "local"}],
        }
        primary = {"replica": False, "token": "a" * 32}
        replica = {"replica": True, "token": "a" * 32}
        with (mock.patch.dict(os.environ, scope, clear=True),
              mock.patch.object(update.cluster_ha, "RECEIPT", receipt),
              mock.patch.object(update.cluster_ha, "private_path") as read):
            read.side_effect = (json.dumps(primary).encode(),)
            with self.assertRaisesRegex(ValueError, "not the provisioned HA replica"):
                update.authorize(rules, local=False)
            read.side_effect = (json.dumps(replica).encode(), json.dumps(config).encode())
            update.authorize(rules, local=False)
            config["read_only"] = False
            read.side_effect = (json.dumps(replica).encode(), json.dumps(config).encode())
            with self.assertRaisesRegex(ValueError, "read-only"):
                update.authorize(rules, local=False)
            receipt.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0)
            with self.assertRaisesRegex(ValueError, "root-only"):
                update.authorize(rules, local=False)
