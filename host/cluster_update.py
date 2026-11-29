"""Verify and apply a signed update on the provisioned HA replica."""

import base64
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

if __package__:
    from . import cluster, cluster_ha
else:
    import cluster
    import cluster_ha


MAX_PACKAGE = 40 << 20
MAX_UNPACKED = 140 << 20
MAX_ENTRIES = 128
RELEASE_PUBLIC_KEY = "2S0WuOACzVsUWKmFKZZ3TMmTNxFFMyFcxnXpI0kw7Z4="
CHECKSUM_PREFIX = b"nx-addon SHA256SUMS v1\n"
OPENSSL = "/usr/bin/openssl"
INSTALL_TIMEOUT = 140
TAG = re.compile(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
HOST_FILE = re.compile(r"host/[a-z][a-z0-9_]{0,62}\.py")
CHECKSUM_LINE = re.compile(rb"([0-9a-f]{64}) [ *]([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)")
LIMITS = {
    "nx-network-admin": 50 << 20,
    "nx-addon.json": 64 << 10,
    "install.sh": 128 << 10,
    "install-host.sh": 128 << 10,
    "install-observer.sh": 128 << 10,
    "install-vip.sh": 128 << 10,
    "nx-network-admin.service": 16 << 10,
    "nx-network-admin-vip.service": 16 << 10,
    "nx-network-observer.service": 16 << 10,
    "nx-network-fakeip.service": 16 << 10,
    "mihomo-ha": 60 << 20,
    "observer.example.json": 64 << 10,
    "README.md": 128 << 10,
    "LICENSE": 64 << 10,
    "THIRD_PARTY_NOTICES.txt": 256 << 10,
    "SHA256SUMS": 16 << 10,
    "SHA256SUMS.sig": 1024,
}
SIDECARS = {"SHA256SUMS", "SHA256SUMS.sig"}
REQUIRED = SIDECARS | {"nx-network-admin", "nx-addon.json", "install.sh", "install-host.sh",
                       "nx-network-admin.service", "nx-network-admin-vip.service",
                       "host/agent.py", "host/cluster_update.py"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version_tuple(tag):
    match = TAG.fullmatch(tag) if isinstance(tag, str) else None
    require(match is not None, "A canonical stable release tag is required")
    return tuple(map(int, match.groups()))


def authorize(rules, *, local):
    scope = rules.get("cluster")
    require(not local and os.environ.get("SSH_ORIGINAL_COMMAND") == "nx-network-agent-v1"
            and os.environ.get("SUDO_USER") == cluster_ha.RPC
            and isinstance(scope, dict) and (scope.get("allow_create") is True or scope.get("allow_adopt") is True),
            "Replica updates require the restricted cluster SSH identity")
    try:
        mode = cluster_ha.RECEIPT.lstat()
        require(stat.S_ISREG(mode.st_mode) and mode.st_uid == 0 and not mode.st_mode & 0o077,
                "A root-only HA replica receipt is required")
        receipt = json.loads(cluster_ha.private_path(cluster_ha.RECEIPT, size=16 << 10))
    except OSError:
        raise ValueError("A root-only HA replica receipt is required") from None
    require(isinstance(receipt, dict) and receipt.get("replica") is True,
            "This node is not the provisioned HA replica")
    cluster.validate_token(receipt.get("token"))
    try:
        config = json.loads(cluster_ha.private_path(cluster_ha.ADMIN_CONFIG / "controller.json", size=64 << 10))
    except OSError:
        raise ValueError("The saved replica topology could not be verified") from None
    adopted = receipt.get("adopt") is True
    require(isinstance(config, dict) and
            ((adopted and scope.get("allow_adopt") is True and config.get("read_only") is not True) or
             (not adopted and scope.get("allow_create") is True and config.get("read_only") is True)),
            "A read-only HA replica or an explicitly adopted writable VIP replica is required")
    pair, hosts = config.get("cluster"), config.get("hosts")
    require(isinstance(pair, dict) and isinstance(pair.get("hosts"), list)
            and len(pair["hosts"]) == 2 and pair["hosts"][0] != "standby" and pair["hosts"][1] == "standby"
            and isinstance(hosts, list) and len(hosts) == 2 and all(isinstance(host, dict) for host in hosts)
            and [(host.get("id"), host.get("transport")) for host in hosts]
            == [(pair["hosts"][0], "ssh"), ("standby", "local")] and hosts[0].get("user") == cluster_ha.RPC,
            "The saved replica topology could not be verified")
    if adopted:
        listen = config.get("listen", "").rsplit(":", 1)
        require(len(listen) == 2 and isinstance(pair.get("vip"), str)
                and config.get("vip_write_address") == f'{pair["vip"]}:{listen[1]}',
                "The writable replica VIP does not match the saved topology")


def decode_package(encoded):
    maximum = ((MAX_PACKAGE + 2) // 3) * 4
    require(isinstance(encoded, str) and 0 < len(encoded) <= maximum, "Invalid replica archive size")
    try:
        package = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ValueError("Invalid replica archive encoding") from None
    require(0 < len(package) <= MAX_PACKAGE, "Invalid replica archive size")
    return package


def package_name():
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    require(arch is not None, "Unsupported replica architecture")
    return f"nx-network-admin-linux-{arch}"


def unpack(archive, root, package):
    root.mkdir()
    prefix = package + "/"
    files = set()
    seen = set()
    raw_tar = root.parent / "release.tar"
    size = 0
    try:
        with gzip.open(archive, "rb") as compressed, raw_tar.open("xb") as output:
            while chunk := compressed.read(1 << 20):
                size += len(chunk)
                require(size <= MAX_UNPACKED, "Unpacked replica archive exceeds its size limit")
                output.write(chunk)
        end = 0
        with tarfile.open(raw_tar, mode="r:") as members:
            for member in members:
                require(len(seen) < MAX_ENTRIES and member.name not in seen and not member.pax_headers,
                        "Unexpected or repeated replica archive entry")
                require(member.offset == end and member.offset_data == end + 512,
                        "Replica archive must use ordinary tar headers")
                end = member.offset_data + ((member.size + 511) // 512) * 512
                seen.add(member.name)
                if member.isdir() and member.name in (package, prefix + "host") and member.size == 0:
                    continue
                require(member.name.startswith(prefix), "Unexpected replica archive root")
                name = member.name.removeprefix(prefix)
                limit = (256 << 10) if HOST_FILE.fullmatch(name) else LIMITS.get(name, 0)
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and 0 < member.size <= limit,
                        "Unexpected replica archive file")
                destination = root / name
                destination.parent.mkdir(exist_ok=True)
                with members.extractfile(member) as source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)
                files.add(name)
        with raw_tar.open("rb") as stream:
            require(size >= end + 1024, "Replica archive has no complete end marker")
            stream.seek(end)
            while chunk := stream.read(1 << 20):
                require(not any(chunk), "Replica archive contains data after its end marker")
    except (tarfile.TarError, EOFError, OSError):
        raise ValueError("Invalid or truncated replica archive") from None
    require(REQUIRED <= files, "Signed replica archive is incomplete")
    return files


def checksum_entries(raw):
    items = {}
    for line in raw.splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        require(match is not None, "Invalid replica SHA256SUMS")
        digest, name = (field.decode("ascii") for field in match.groups())
        require(name not in items, "Repeated replica checksum")
        items[name] = digest
    return items


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_signature(raw, signature_text, directory):
    try:
        signature = base64.b64decode(signature_text.strip(), validate=True)
    except ValueError:
        raise ValueError("Invalid replica release signature") from None
    require(len(signature) == 64, "Invalid replica release signature")
    public = directory / "developer.der"
    payload = directory / "checksum-message"
    detached = directory / "checksum-signature"
    public.write_bytes(bytes.fromhex("302a300506032b6570032100") + base64.b64decode(RELEASE_PUBLIC_KEY))
    payload.write_bytes(CHECKSUM_PREFIX + raw)
    detached.write_bytes(signature)
    try:
        check = subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
             "-inkey", public, "-in", payload, "-sigfile", detached],
            env=cluster_ha.SAFE_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("The replica release signature could not be verified") from None
    require(check.returncode == 0, "Replica release signature did not match the pinned developer key")


def verify_package(archive, directory, tag):
    root = directory / "package"
    files = unpack(archive, root, package_name())
    raw = (root / "SHA256SUMS").read_bytes()
    verify_signature(raw, (root / "SHA256SUMS.sig").read_bytes(), directory)
    expected = checksum_entries(raw)
    require(expected.keys() == files - SIDECARS, "Signed replica checksums do not cover the exact archive")
    for name, checksum in expected.items():
        require(hmac.compare_digest(digest(root / name), checksum), "Replica archive checksum mismatch")
    manifest = json.loads((root / "nx-addon.json").read_bytes())
    require(isinstance(manifest, dict) and manifest.get("slug") == cluster_ha.ADMIN
            and manifest.get("version") == tag[1:],
            "Signed replica manifest does not match the requested release")
    return root, expected["nx-network-admin"]


def installed_tag():
    binary = cluster_ha.ADMIN_BINARY
    info = binary.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "The installed replica executable is not trusted")
    tag = "v" + cluster_ha.checked(str(binary), "version", timeout=10).decode("ascii").strip()
    version_tuple(tag)
    return tag


def install(root, archive, tag):
    cluster_ha.checked(
        "/bin/sh", str(root / "install.sh"), "--version", tag, "--binary-file", str(archive),
        "--sha256", digest(archive), "--skip-mihomo", timeout=INSTALL_TIMEOUT,
    )


def handle(op, args, rules, *, local):
    require(op == "cluster.update.install" and set(args) == {"version", "archive"},
            "Invalid replica update operation")
    authorize(rules, local=local)
    tag = args["version"]
    target = version_tuple(tag)
    previous = version_tuple(installed_tag())
    require(target >= previous, "Replica downgrades are disabled")
    with tempfile.TemporaryDirectory(prefix="nx-replica-update-") as temp:
        directory = Path(temp)
        archive = directory / "release.tar.gz"
        archive.write_bytes(decode_package(args["archive"]))
        root, binary_digest = verify_package(archive, directory, tag)
        if target > previous:
            install(root, archive, tag)
        require(installed_tag() == tag and hmac.compare_digest(digest(cluster_ha.ADMIN_BINARY), binary_digest),
                "The replica did not confirm the signed release executable")
        for unit in (cluster_ha.BACKEND_UNIT, cluster_ha.VIP_UNIT):
            cluster_ha.checked("systemctl", "is-active", "--quiet", unit, timeout=10)
    return {"version": tag[1:]}
